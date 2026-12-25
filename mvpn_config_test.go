package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const mvTestConfig = `router-id 10.0.0.1
ip multicast-routing vrf RED
interface eth1
 vrf forwarding RED
 ip address 192.168.1.1 255.255.255.0
 ip pim sparse-mode
vrf definition RED
 rd 65000:1
 route-target both 65000:100
 address-family ipv4
  mdt auto-discovery ingress-replication
  mdt default ingress-replication
  mdt overlay use-bgp spt-only
  mdt limit joins 50
  mdt limit sources 60
 exit-address-family
router bgp 65000
 neighbor 10.0.0.9 remote-as 65000
 address-family ipv4 mvpn
  neighbor 10.0.0.9 activate
`

func TestMVPNConfig(t *testing.T) {
	c := afParse(t, mvTestConfig)
	p, idle := planMVPN(c)
	if p == nil || len(idle) != 0 || len(p.VRFs) != 1 {
		t.Fatalf("plan %+v, idle %+v", p, idle)
	}
	v := p.VRFs[0]
	if p.PE != ip("10.0.0.1") || p.ASN != 65000 || v.Name != "RED" || v.Num == 0 || v.Fam[1] != nil || *v.Fam[0] != (mvFamPlan{50, 60}) ||
		len(v.Imp) != 1 || len(v.Exp) != 1 {
		t.Errorf("plan %+v %+v", p, v)
	}
	if out := renderIOS(c); !strings.Contains(out, " address-family ipv4\n  mdt auto-discovery ingress-replication\n") {
		t.Errorf("rendered:\n%s", out)
	}

	// without one of its parts it is idle, says which, and nothing is refused
	for line, why := range map[string]string{
		"  mdt auto-discovery ingress-replication\n": "no mdt auto-discovery",
		"  mdt default ingress-replication\n":        "no mdt default",
		"  mdt overlay use-bgp spt-only\n":           "no mdt overlay",
		" rd 65000:1\n":                              "no rd",
		" route-target both 65000:100\n":             "no route-target",
		"ip multicast-routing vrf RED\n":             "ip multicast-routing vrf RED",
	} {
		c := afParse(t, strings.Replace(mvTestConfig, line, "", 1))
		if p, idle := planMVPN(c); p != nil || len(idle) != 1 || !strings.Contains(idle[0].Why, why) {
			t.Errorf("without %q: %+v %+v", line, p, idle)
		}
	}
	// nothing is on by itself
	if p, idle := planMVPN(afParse(t, "router-id 10.0.0.1\nvrf definition RED\n rd 65000:1\nrouter bgp 65000\n")); p != nil || idle != nil {
		t.Errorf("a plain VRF: %+v %+v", p, idle)
	}
	if _, err := parseIOS(strings.Replace(mvTestConfig, "joins 50", "joins 10001", 1)); err == nil {
		t.Error("a limit out of range is accepted")
	}
	if c := afParse(t, strings.Replace(mvTestConfig, " spt-only", "", 1)); c.vrfConf("RED").MVPN.Overlay != "shared" {
		t.Error("mdt overlay use-bgp is not kept as typed")
	} else if st := mvpnStatus(nil, c); len(st.VRFs) != 0 {
		t.Errorf("status without a running instance: %+v", st)
	}
}

func TestMVPNShow(t *testing.T) {
	s := newMVSim(t, 3, false)
	k, p := s.flow(0)
	s.pes[0].reach(p, true)
	s.pes[1].member(k, true)
	s.quiet()
	c := afParse(t, strings.Replace(mvTestConfig, " spt-only", "", 1))
	show := func(st MVPNStatus, cmd string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) }))
		defer srv.Close()
		out := &strings.Builder{}
		return cliRun(t, &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1"}, out, cmd)
	}
	out := show(mvpnStatus(s.pes[0].m, c), "show mvpn detail")
	wantLines(t, out, "Multicast VPN, PE address 10.0.0.1", "VRF RED, ipv4: up, ingress replication", "Other PEs: 10.0.0.2, 10.0.0.3",
		"to-core", "PE 10.0.0.2: label ", "transport labels 16", "shared trees across the core are not supported")
	out = show(mvpnStatus(s.pes[1].m, c), "show mvpn vrf RED detail")
	wantLines(t, out, "from-core", "10.0.0.1")
	out = show(mvpnStatus(nil, afParse(t, strings.Replace(mvTestConfig, " rd 65000:1\n", "", 1))), "show mvpn")
	wantLines(t, out, "VRF RED, ipv4: idle: the VRF has no rd")
}

// The routes of a VRF name the PE and VRF, and nobody but the PE says so.
func TestMVPNVRFExport(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}}, &PolicyConfig{})
	p := pfx("192.168.1.0/24")
	a := ceAttrs()
	a.ExtCommunities = []uint64{mvImportEC(ip("9.9.9.9"), 9)}
	r.v.bgp.addPath(r.ce, prefixNLRI(p), a, nil)
	r.m.drain()
	comms := func() string {
		d := r.global.dests[r.v.vpnNLRI(prefixNLRI(p))]
		if d == nil || d.best == nil {
			t.Fatal("not exported")
		}
		return extCommsText(d.best.Attrs.ExtCommunities)
	}
	if s := comms(); strings.Contains(s, "MVPN") {
		t.Errorf("a customer's community is passed on: %s", s)
	}
	want := []uint64{mvImportEC(ip("10.255.0.1"), 1), mvSourceASEC(65000)}
	r.m.setMVPN(map[mvVRFFam][]uint64{{"red", false}: want})
	r.m.drain()
	if s := comms(); !strings.Contains(s, extCommsText(want)) || strings.Contains(s, "9.9.9.9") {
		t.Errorf("communities %s", s)
	}
	r.m.setMVPN(nil)
	r.m.drain()
	if s := comms(); strings.Contains(s, "MVPN") {
		t.Errorf("left behind: %s", s)
	}
}

type mvFakeL2 struct {
	evFakeL2
	*mvFake
}

func (x mvFakeL2) SetCore(i []string) error { return x.evFakeL2.SetCore(i) }

// VPP passes the labels of multicast VPNs to the kernel, and stops when they are gone.
func TestMVPNVPPLabels(t *testing.T) {
	r := newVPPL2Rig(t)
	k := &mvFake{labels: map[uint32][2]uint32{}, copies: map[uint32]pwTxValue{}, send: map[sgKey][]uint32{}, take: map[sgKey]mvTake{}}
	r.s.k = mvFakeL2{*r.k, k}
	has := func() bool {
		r.f.mu.Lock()
		defer r.f.mu.Unlock()
		return r.f.mpls["70000/true"] != nil
	}
	r.ok(r.s.SetCore([]string{"vpp1"}))
	r.ok(r.s.SetLabel(70000, 1001, 5))
	r.settled()
	if !has() || k.labels[70000] != [2]uint32{1001, 5} {
		t.Errorf("label in VPP %v, in the kernel %v", has(), k.labels)
	}
	r.s.DelLabel(70000)
	r.settled()
	if has() || len(k.labels) != 0 {
		t.Errorf("left: VPP %v, kernel %v", has(), k.labels)
	}
	r.ok(r.s.SetLabel(70000, 1001, 5))
	r.s.CloseMVPN()
	r.settled()
	if has() {
		t.Error("VPP still hands the label over after the stop")
	}
}

// Typed in a terminal: the submode is left with exit-address-family, and "no" takes the
// lines back.
func TestMVPNTyped(t *testing.T) {
	r := newE2ERig(t, "router-id 10.0.0.1\nvrf definition RED\n rd 65000:1\nrouter bgp 65000\nend\n")
	r.mustApply(t, "vrf definition RED", "address-family ipv4", "mdt auto-discovery ingress-replication", "mdt default ingress-replication",
		"mdt limit joins 50", "exit-address-family", "route-target both 65000:100", "end")
	c := r.r.config()
	if m := c.vrfConf("RED").MVPN; m == nil || !m.AutoDiscovery || !m.Default || m.Joins != 50 || len(c.vrfConf("RED").RouteTargets) != 1 {
		t.Fatalf("typed: %s", renderIOS(c))
	}
	r.mustApply(t, "vrf definition RED", "address-family ipv4", "no mdt default ingress-replication", "no mdt limit joins 50", "end")
	if m := r.r.config().vrfConf("RED").MVPN; m == nil || m.Default || m.Joins != 0 || !m.AutoDiscovery {
		t.Errorf("after no: %+v", m)
	}
	r.mustApply(t, "vrf definition RED", "no address-family ipv4", "end")
	if m := r.r.config().vrfConf("RED").MVPN; m != nil {
		t.Errorf("after no address-family: %+v", m)
	}
}
