package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------- codec

func TestVPNv4RoundTrip(t *testing.T) {
	rd, _ := parseRD("65000:7")
	a := &pathAttrs{Origin: originIGP, NextHop: ip("1.1.1.1"), HasLocalPref: true, LocalPref: 100}
	reach := []nlri{{Fam: famVPNv4, RD: rd, Prefix: pfx("10.1.0.0/24")}, {Fam: famVPNv4, RD: rd, Prefix: pfx("0.0.0.0/0")}}
	label := func(nlri) []byte { return mplsLabelField(1234, true) }
	raw := encodeMPUpdate(famVPNv4, a, reach, nil, true, label)
	u, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil {
		t.Fatal(err)
	}
	r := u.MPReach
	if r == nil || r.Fam != famVPNv4 || r.NextHop != ip("1.1.1.1") || !reflect.DeepEqual(r.NLRI, reach) {
		t.Fatalf("mp_reach %+v", r)
	}
	if got := labelsFromField(r.labels[reach[0]]); !reflect.DeepEqual(got, []uint32{1234}) {
		t.Fatalf("label %v", got)
	}
	raw = encodeMPUpdate(famVPNv4, nil, nil, reach[:1], true, nil)
	u, err = decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil || u.MPUnreach == nil || !reflect.DeepEqual(u.MPUnreach.NLRI, reach[:1]) {
		t.Fatalf("mp_unreach %v %+v", err, u.MPUnreach)
	}
}

func TestVPNv6OverIPv4NextHop(t *testing.T) {
	rd, _ := parseRD("1.1.1.1:3")
	a := &pathAttrs{Origin: originIGP, NextHop: ip("1.1.1.1"), HasLocalPref: true, LocalPref: 100}
	reach := []nlri{{Fam: famVPNv6, RD: rd, Prefix: pfx("2001:db8:5::/48")}}
	raw := encodeMPUpdate(famVPNv6, a, reach, nil, true, func(nlri) []byte { return mplsLabelField(16, true) })
	u, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil {
		t.Fatal(err)
	}
	r := u.MPReach
	if r == nil || r.NextHop != ip("1.1.1.1") || !reflect.DeepEqual(r.NLRI, reach) {
		t.Fatalf("mp_reach %+v", r)
	}
	if reach[0].String() != "1.1.1.1:3:2001:db8:5::/48" {
		t.Fatalf("string %s", reach[0])
	}
}

func TestParseRD(t *testing.T) {
	for _, s := range []string{"65000:1", "1.2.3.4:5", "4200000000:9"} {
		rd, err := parseRD(s)
		if err != nil || rd.String() != s {
			t.Errorf("%s: %v %s", s, err, rd)
		}
	}
	for _, s := range []string{"x", "65000", "1.2.3.4:70000", "65536:70000"} {
		if _, err := parseRD(s); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

// ---------------------------------------------------------------- leaking

type vrfRig struct {
	m      *VRFs
	global *BGP
	pe     *session // iBGP session of the default instance (another PE)
	v      *VRF
	ce     *session // eBGP session of the VRF instance
}

func newVRFRig(t *testing.T, vc VRFConfig, pc *PolicyConfig) *vrfRig {
	t.Helper()
	g, _, pe := policyBGP(t, pc, NeighborConfig{})
	pe.families[famVPNv4], pe.families[famVPNv6], pe.families[famEVPN] = true, true, true
	vb, ce, _ := policyBGP(t, pc, NeighborConfig{})
	vb.vrf = vc.Name
	m := newVRFs(g, g.pol, nil, ip("10.255.0.1"))
	vc.num = 1
	p, err := vc.params(65000, ip("1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	v := &VRF{cfg: &vc, p: p, name: vc.Name, rmac: routerMAC(ip("1.1.1.1")), mrib: vb.mrib, bgp: vb, brIdx: 7}
	m.add(v)
	return &vrfRig{m, g, pe, v, ce}
}

func ceAttrs() *pathAttrs {
	return &pathAttrs{Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{65002}}}, NextHop: ip("10.0.0.2")}
}

func peAttrs(rts ...string) *pathAttrs {
	a := &pathAttrs{Origin: originIGP, NextHop: ip("2.2.2.2"), HasLocalPref: true, LocalPref: 100}
	for _, s := range rts {
		rt, _ := parseRouteTarget(s)
		a.ExtCommunities = append(a.ExtCommunities, rt)
	}
	return a
}

func hasRT(a *pathAttrs, s string) bool {
	rt, _ := parseRouteTarget(s)
	for _, c := range a.ExtCommunities {
		if c == rt {
			return true
		}
	}
	return false
}

func TestVRFExport(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}, VNI: 5000}, &PolicyConfig{})
	p := pfx("192.168.1.0/24")
	r.v.bgp.addPath(r.ce, prefixNLRI(p), ceAttrs(), nil)
	r.m.drain()

	vpn := nlri{Fam: famVPNv4, RD: r.v.p.rd, Prefix: p}
	d := r.global.dests[vpn]
	if d == nil || d.best == nil {
		t.Fatal("no VPNv4 route exported")
	}
	if !bytes.Equal(d.best.extra, mplsLabelField(1000, true)) || !hasRT(d.best.Attrs, "65000:100") {
		t.Fatalf("vpn route extra %x attrs %+v", d.best.extra, d.best.Attrs.ExtCommunities)
	}
	if d.best.Attrs.asPathString() != "65002" {
		t.Fatalf("as path %q", d.best.Attrs.asPathString())
	}
	t5, _ := r.v.type5(p)
	d5 := r.global.dests[t5]
	if d5 == nil || d5.best == nil {
		t.Fatal("no type-5 route exported")
	}
	if a := d5.best.Attrs; a.NextHop != ip("10.255.0.1") || routerMACOf(a).String() != r.v.rmac.String() || !hasRT(a, "65000:100") {
		t.Fatalf("type-5 attrs %+v", a)
	}
	// RD:prefix shown separately by the API
	st := r.global.RIBStatus()
	found := false
	for _, s := range st {
		if s.Family == "ipv4-vpn" && s.RD == "65000:1" && s.Prefix == "192.168.1.0/24" {
			found = true
		}
	}
	if !found {
		t.Fatalf("RIBStatus %+v", st)
	}

	// CE withdraws: both VPN routes go
	r.v.bgp.withdrawPath(r.ce, prefixNLRI(p))
	r.m.drain()
	if d := r.global.dests[vpn]; d != nil && d.best != nil {
		t.Fatal("VPNv4 route not withdrawn")
	}
	if d := r.global.dests[t5]; d != nil && d.best != nil {
		t.Fatal("type-5 route not withdrawn")
	}
}

func TestVRFImportMPLS(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", ImportRT: []string{"65000:100"}, ExportRT: []string{"65000:100"}}, &PolicyConfig{})
	rd2, _ := parseRD("65000:2")
	n := nlri{Fam: famVPNv4, RD: rd2, Prefix: pfx("10.9.0.0/24")}
	r.global.addPath(r.pe, n, peAttrs("65000:100"), mplsLabelField(2001, true))
	other := nlri{Fam: famVPNv4, RD: rd2, Prefix: pfx("10.10.0.0/24")}
	r.global.addPath(r.pe, other, peAttrs("65000:999"), mplsLabelField(2002, true))
	r.m.drain()

	var got *Route
	for _, rt := range r.v.mrib.Selected() {
		if rt.Prefix == pfx("10.9.0.0/24") {
			got = &rt
		}
		if rt.Prefix == pfx("10.10.0.0/24") {
			t.Fatal("route with a foreign route target imported")
		}
	}
	if got == nil || got.Encap != "mpls" || !reflect.DeepEqual(got.Labels, []uint32{2001}) || got.NextHop != ip("2.2.2.2") || got.Distance != distIBGP {
		t.Fatalf("imported route %+v", got)
	}
	// the imported path is not exported back as a VPN route of this VRF
	if d := r.global.dests[nlri{Fam: famVPNv4, RD: r.v.p.rd, Prefix: pfx("10.9.0.0/24")}]; d != nil && d.best != nil {
		t.Fatal("imported route re-exported")
	}
	// and the VRF table shows where it came from
	st := r.v.bgp.RIBStatus()
	if len(st) != 1 || st[0].Imported == "" || st[0].NextHop != "2.2.2.2" {
		t.Fatalf("vrf rib %+v", st)
	}

	r.global.withdrawPath(r.pe, n)
	r.m.drain()
	for _, rt := range r.v.mrib.Selected() {
		if rt.Prefix == pfx("10.9.0.0/24") {
			t.Fatal("route not withdrawn from the vrf")
		}
	}
	if len(r.v.imported) != 0 {
		t.Fatalf("imported %v", r.v.imported)
	}
}

func TestVRFImportType5(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "blue", VNI: 5000}, &PolicyConfig{})
	rd, _ := parseRD("2.2.2.2:5000")
	n, extra := (&evpnRoute{Type: evpnIPPrefix, RD: rd, Prefix: pfx("10.8.0.0/24"), Labels: []uint32{5000}}).nlri()
	a := peAttrs("65000:5000") // the default EVPN route target, ASN:VNI
	rmac := routerMAC(ip("2.2.2.2"))
	a.ExtCommunities = append(a.ExtCommunities, encapVXLAN(), routerMACComm(rmac))
	r.global.addPath(r.pe, n, a, extra)
	r.m.drain()

	var got *Route
	for _, rt := range r.v.mrib.Selected() {
		if rt.Prefix == pfx("10.8.0.0/24") {
			got = &rt
		}
	}
	if got == nil || got.Encap != "vxlan" || got.VNI != 5000 || !got.Onlink || got.Ifindex != 7 || got.NextHop != ip("2.2.2.2") {
		t.Fatalf("type-5 route %+v", got)
	}
	if r.m.rmacRef[rmacKey{"blue", 5000, ip("2.2.2.2"), rmac.String()}] != 1 {
		t.Fatalf("rmac refs %v", r.m.rmacRef)
	}
	r.global.withdrawPath(r.pe, n)
	r.m.drain()
	if len(r.m.rmacRef) != 0 || len(r.v.imported) != 0 {
		t.Fatalf("refs %v imported %v", r.m.rmacRef, r.v.imported)
	}
}

func TestVRFImportExportMaps(t *testing.T) {
	pc := &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"BLOCK": {{Seq: 5, Action: "permit", Prefix: "10.9.0.0/24"}}},
		RouteMaps: map[string][]RouteMapEntry{
			"IMP": {{Seq: 10, Action: "deny", Match: RouteMapMatch{PrefixList: "BLOCK"}}, {Seq: 20, Action: "permit"}},
			"EXP": {{Seq: 10, Action: "permit", Set: RouteMapSet{Community: []string{"65000:42"}}}},
		},
	}
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}, ImportMap: "IMP", ExportMap: "EXP"}, pc)
	rd2, _ := parseRD("65000:2")
	r.global.addPath(r.pe, nlri{Fam: famVPNv4, RD: rd2, Prefix: pfx("10.9.0.0/24")}, peAttrs("65000:100"), mplsLabelField(2001, true))
	r.global.addPath(r.pe, nlri{Fam: famVPNv4, RD: rd2, Prefix: pfx("10.7.0.0/24")}, peAttrs("65000:100"), mplsLabelField(2001, true))
	r.v.bgp.addPath(r.ce, prefixNLRI(pfx("192.168.1.0/24")), ceAttrs(), nil)
	r.m.drain()
	if len(r.v.imported) != 1 {
		t.Fatalf("import map: imported %v", r.v.imported)
	}
	d := r.global.dests[nlri{Fam: famVPNv4, RD: r.v.p.rd, Prefix: pfx("192.168.1.0/24")}]
	if d == nil || d.best == nil || communitiesString(d.best.Attrs.Communities) != "65000:42" {
		t.Fatal("export map did not set the community")
	}
}

// ---------------------------------------------------------------- config

const vrfIOS = `hostname pe1
router-id 1.1.1.1
vrf definition red
 rd 65000:1
 route-target both 65000:100
 mpls label 100
 import map RM-IN
!
vrf definition blue
 route-target import 65000:200
 route-target export 65000:201
 vni 5000
 table 2000
!
interface eth1
 vrf forwarding red
 ip address 192.168.1.1 255.255.255.0
!
interface eth2
 ip address 10.0.0.1 255.255.255.0
!
route-map RM-IN permit 10
!
l2vpn evpn
 vtep source 10.0.0.1
!
router bgp 65000
 neighbor 10.0.0.2 remote-as 65000
 address-family vpnv4 unicast
  neighbor 10.0.0.2 activate
 exit-address-family
 address-family vpnv6
  neighbor 10.0.0.2 activate
 exit-address-family
 address-family l2vpn evpn
  neighbor 10.0.0.2 activate
 exit-address-family
 address-family ipv4 vrf red
  neighbor 192.168.1.2 remote-as 65010
  neighbor 192.168.1.2 soft-reconfiguration inbound
  redistribute connected
  network 172.16.0.0 mask 255.255.0.0
 exit-address-family
 address-family ipv6 vrf blue
  network 2001:db8:9::/48
 exit-address-family
!
ip route vrf red 172.16.0.0 255.255.0.0 192.168.1.2
ipv6 route vrf blue 2001:db8:9::/48 2001:db8::1
`

func TestVRFIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(vrfIOS)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.VRFs) != 2 {
		t.Fatalf("vrfs %+v", c.VRFs)
	}
	red, blue := c.VRFs[0], c.VRFs[1]
	if red.RD != "65000:1" || red.Label != 100 || red.ImportMap != "RM-IN" || !reflect.DeepEqual(red.RouteTargets, []string{"65000:100"}) {
		t.Fatalf("red %+v", red)
	}
	if blue.VNI != 5000 || blue.Table != 2000 || blue.ImportRT[0] != "65000:200" || blue.ExportRT[0] != "65000:201" {
		t.Fatalf("blue %+v", blue)
	}
	if red.BGP == nil || len(red.BGP.Neighbors) != 1 || !red.BGP.Neighbors[0].SoftReconfigIn ||
		!reflect.DeepEqual(red.BGP.Neighbors[0].Families, []string{"ipv4"}) || red.BGP.Networks[0] != "172.16.0.0/16" ||
		red.BGP.Redistribute[0] != "connected" {
		t.Fatalf("red bgp %+v", red.BGP)
	}
	if len(red.StaticRoutes) != 1 || len(blue.StaticRoutes) != 1 || len(c.StaticRoutes) != 0 {
		t.Fatalf("static routes %+v %+v %+v", red.StaticRoutes, blue.StaticRoutes, c.StaticRoutes)
	}
	if c.Interfaces[0].VRF != "red" {
		t.Fatalf("interfaces %+v", c.Interfaces)
	}
	if fams := c.BGP.Neighbors[0].Families; !reflect.DeepEqual(fams, []string{"ipv4-vpn", "ipv6-vpn", "evpn"}) {
		t.Fatalf("global families %v", fams)
	}
	if len(c.BGP.Networks) != 0 {
		t.Fatalf("vrf network leaked into the global instance: %v", c.BGP.Networks)
	}
	text := renderIOS(c)
	for _, want := range []string{"vrf definition red\n rd 65000:1\n", " vrf forwarding red\n", "address-family vpnv4 unicast",
		"address-family ipv4 vrf red", "ip route vrf red 172.16.0.0 255.255.0.0 192.168.1.2", "ipv6 route vrf blue 2001:db8:9::/48 2001:db8::1"} {
		if !strings.Contains(text, want) {
			t.Errorf("render lacks %q:\n%s", want, text)
		}
	}
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	j1, _ := json.Marshal(c)
	j2, _ := json.Marshal(c2)
	if !bytes.Equal(j1, j2) {
		t.Fatalf("round trip differs:\n%s\n%s", j1, j2)
	}
}

func TestVRFConfigErrors(t *testing.T) {
	for name, text := range map[string]string{
		"undefined vrf":   "router-id 1.1.1.1\ninterface eth1\n vrf forwarding nope\n",
		"route undefined": "router-id 1.1.1.1\nip route vrf nope 10.0.0.0 255.0.0.0 1.1.1.2\n",
		"vni no evpn":     "router-id 1.1.1.1\nvrf definition red\n vni 10\nrouter bgp 65000\n",
		"rd no bgp":       "router-id 1.1.1.1\nvrf definition red\n rd 65000:1\n",
		"bad rd":          "router-id 1.1.1.1\nvrf definition red\n rd banana\n",
		"redist dhcp":     "router-id 1.1.1.1\nvrf definition red\nrouter bgp 65000\n address-family ipv4 vrf red\n  redistribute dhcp\n", // ospf, ospf6, isis: the VRF's instances (igp_vrf.go)
		"dup label":       "router-id 1.1.1.1\nvrf definition a\n mpls label 100\nvrf definition b\n mpls label 100\n",
	} {
		if _, err := parseIOS(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVRFParamsDefaults(t *testing.T) {
	v := VRFConfig{Name: "x", VNI: 300, num: 3}
	p, err := v.params(65000, ip("1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	if p.table != 1003 || p.label != 1002 || p.vpn || p.evpnRD.String() != "1.1.1.1:300" || !p.evpnRTsDefault {
		t.Fatalf("%+v rd %s", p, p.evpnRD)
	}
	if rts := rtStrings(p.evpnExportRT); !reflect.DeepEqual(rts, []string{"65000:300"}) {
		t.Fatalf("rts %v", rts)
	}
}

// ---------------------------------------------------------------- CLI

func newVRFCLI(t *testing.T) (*cliCtx, *strings.Builder, *[]string) {
	t.Helper()
	var seen []string
	mux := http.NewServeMux()
	j := func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }
	mux.HandleFunc("/api/system", func(w http.ResponseWriter, _ *http.Request) {
		j(w, map[string]any{"RouterID": "1.1.1.1", "ASN": 65000})
	})
	mux.HandleFunc("/api/vrfs", func(w http.ResponseWriter, _ *http.Request) {
		j(w, []VRFStatus{{Name: "red", Table: 1001, Interfaces: []string{"eth1"}, RD: "65000:1", Label: 1000,
			ImportRT: []string{"65000:100"}, ExportRT: []string{"65000:100"}, Routes: 3, Imported: 1, Neighbors: 1},
			{Name: "blue", Table: 1002, VNI: 5000, EVPNRD: "1.1.1.1:5000", RouterMAC: "02:00:01:01:01:01"}})
	})
	mux.HandleFunc("/api/rib", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, "rib vrf="+r.URL.Query().Get("vrf"))
		if r.URL.Query().Get("vrf") != "red" {
			j(w, []RIBEntry{})
			return
		}
		j(w, []RIBEntry{
			{Route: Route{Prefix: pfx("10.9.0.0/24"), NextHop: ip("2.2.2.2"), Proto: "bgp", Distance: 200, Encap: "mpls", Labels: []uint32{2001}}, Selected: true},
			{Route: Route{Prefix: pfx("10.8.0.0/24"), NextHop: ip("3.3.3.3"), Proto: "bgp", Distance: 200, Encap: "vxlan", VNI: 5000, Onlink: true}, Selected: true, FIB: true},
		})
	})
	mux.HandleFunc("/api/bgp/rib", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, "bgp vrf="+r.URL.Query().Get("vrf"))
		j(w, []BGPRouteStatus{
			{Family: "ipv4-vpn", RD: "65000:2", Prefix: "10.9.0.0/24", Best: true, Internal: true, NextHop: "2.2.2.2", From: "2.2.2.2", Origin: "i", LocalPref: "100"},
			{Family: "ipv4-vpn", RD: "65000:1", Prefix: "192.168.1.0/24", Best: true, NextHop: "0.0.0.0", From: "local", ASPath: "65010", Origin: "i", Weight: 32768},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out := &strings.Builder{}
	return &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}, out, &seen
}

func TestCLIShowVRF(t *testing.T) {
	c, out, seen := newVRFCLI(t)
	got := cliRun(t, c, out, "show vrf")
	wantLines(t, got, "Name  Table  Default RD  L3VNI  Label  Interfaces", "red   1001   65000:1     -      1000   eth1", "blue  1002   -           5000   -")
	got = cliRun(t, c, out, "show vrf detail")
	wantLines(t, got, "VRF red; table 1001", "  RD 65000:1, VPN label 1000", "  L3VNI 5000, EVPN RD 1.1.1.1:5000, router MAC 02:00:01:01:01:01",
		"  Import route-targets: 65000:100")

	got = cliRun(t, c, out, "show ip route vrf red")
	wantLines(t, got, "B>  10.9.0.0/24 [200/0] via 2.2.2.2 (vrf default), label 2001", "B>* 10.8.0.0/24 [200/0] via 3.3.3.3 onlink, vni 5000")
	if (*seen)[len(*seen)-1] != "rib vrf=red" {
		t.Fatalf("vrf not passed: %v", *seen)
	}
	cliRun(t, c, out, "show ip route")
	if (*seen)[len(*seen)-1] != "rib vrf=" || c.vrf != "" {
		t.Fatalf("vrf leaked into the next command: %v", *seen)
	}

	got = cliRun(t, c, out, "show bgp ipv4 vpn")
	wantLines(t, got, "Route Distinguisher: 65000:1", "Route Distinguisher: 65000:2", "*>i  10.9.0.0/24", "Displayed 2 routes and 2 total paths")
	if strings.Index(got, "65000:1") > strings.Index(got, "65000:2") {
		t.Errorf("not sorted by RD:\n%s", got)
	}
	got = cliRun(t, c, out, "show ip bgp vrf red")
	wantLines(t, got, "local router ID is 1.1.1.1, vrf red")
	if !contains(*seen, "bgp vrf=red") {
		t.Fatalf("bgp vrf not passed: %v", *seen)
	}
	cliRun(t, c, out, "show bgp vrf red ipv6 unicast")
	cliRun(t, c, out, "show bgp vrf red summary")
}

func TestCLIConfigureVRF(t *testing.T) {
	f, c, out := newFakeRouter(t)
	configure(t, c, out,
		"vrf definition red",
		"rd 65000:1",
		"route-target both 65000:100",
		"exit",
		"int eth0",
		"vrf forwarding red",
		"exit",
		"ip route vrf red 10.5.0.0 255.255.0.0 10.0.0.9",
		"router bgp 65001",
		"address-family vpnv4",
		"neighbor 9.9.9.9 activate",
		"exit",
		"address-family ipv4 vrf red",
		"neighbor 10.0.0.2 remote-as 65010",
		"redistribute connected",
		"end",
	)
	if len(f.posted) != 1 {
		t.Fatalf("posted %d: %s", len(f.posted), out)
	}
	cfg, err := parseIOS(f.posted[0])
	if err != nil {
		t.Fatalf("%v\n%s", err, f.posted[0])
	}
	if len(cfg.VRFs) != 1 || cfg.VRFs[0].RD != "65000:1" || cfg.Interfaces[0].VRF != "red" || len(cfg.VRFs[0].StaticRoutes) != 1 ||
		cfg.VRFs[0].BGP == nil || cfg.VRFs[0].BGP.Neighbors[0].RemoteAS != 65010 || !contains(cfg.BGP.Neighbors[0].Families, "ipv4-vpn") {
		t.Fatalf("config %+v\n%s", cfg.VRFs, f.posted[0])
	}
}

func TestVRFApplyPolicyReleaks(t *testing.T) {
	exp := func(comm string) *PolicyConfig {
		return &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{
			"EXP": {{Seq: 10, Action: "permit", Set: RouteMapSet{Community: []string{comm}}}}}}
	}
	vc := VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}, ExportMap: "EXP"}
	r := newVRFRig(t, vc, exp("65000:1"))
	r.v.bgp.addPath(r.ce, prefixNLRI(pfx("192.168.1.0/24")), ceAttrs(), nil)
	r.m.drain()
	vpn := nlri{Fam: famVPNv4, RD: r.v.p.rd, Prefix: pfx("192.168.1.0/24")}
	if got := communitiesString(r.global.dests[vpn].best.Attrs.Communities); got != "65000:1" {
		t.Fatalf("before: %q", got)
	}
	cfg := &Config{BGP: &BGPConfig{ASN: 65000}, VRFs: []VRFConfig{vc}, policy: mustPolicy(t, exp("65000:2"))}
	r.m.ApplyPolicy(cfg)
	r.m.drain()
	if got := communitiesString(r.global.dests[vpn].best.Attrs.Communities); got != "65000:2" {
		t.Fatalf("after live policy change: %q", got)
	}
}

// rtattrs parses the attributes after a struct rtmsg.
func rtattrs(t *testing.T, msg []byte) map[uint16][]byte {
	t.Helper()
	out := map[uint16][]byte{}
	b := msg[12:]
	for len(b) >= 4 {
		l := int(b[0]) | int(b[1])<<8
		typ := (uint16(b[2]) | uint16(b[3])<<8) &^ nlaFNested
		if l < 4 || l > len(b) {
			t.Fatalf("bad rtattr length %d", l)
		}
		out[typ] = b[4:l]
		b = b[(l+3)&^3:]
	}
	return out
}

func TestRouteMsgVRF(t *testing.T) {
	// IPv6 prefix via an IPv4 VTEP: IPv4-mapped gateway, on-link, table > 255
	r := &Route{Prefix: pfx("2001:db8:200:2::/64"), NextHop: ip("10.91.4.3"), Ifindex: 9, Onlink: true, Proto: "bgp"}
	m := routeMsg(rtmNewRoute, r, 1001)
	if m[0] != afINET6 || m[4] != 0 || m[8]&rtnhFOnlink == 0 {
		t.Fatalf("rtmsg % x", m[:12])
	}
	a := rtattrs(t, m)
	if _, via := a[rtaVia]; via {
		t.Fatal("IPv6 routes must not use RTA_VIA")
	}
	if !bytes.Equal(a[rtaGateway], ip("::ffff:10.91.4.3").AsSlice()) || !bytes.Equal(a[rtaTable], nlU32(1001)) || !bytes.Equal(a[rtaOif], nlU32(9)) {
		t.Fatalf("attrs %x", a)
	}
	// MPLS VPN route: encap mpls with the label stack (bottom of stack set)
	r = &Route{Prefix: pfx("10.9.0.0/24"), NextHop: ip("10.0.0.2"), Ifindex: 3, Proto: "bgp", Labels: []uint32{2001}}
	a = rtattrs(t, routeMsg(rtmNewRoute, r, 1001))
	if !bytes.Equal(a[rtaEncapType], []byte{1, 0}) {
		t.Fatalf("encap type %x", a[rtaEncapType])
	}
	want := []byte{0, 0x7d, 0x11, 0} // 2001<<12 | BOS, big endian
	if !bytes.Contains(a[rtaEncap], want) {
		t.Fatalf("label stack %x", a[rtaEncap])
	}
}

// TestRouteMsgBehindLocal: a host route of a VRF must not hide that its address is the
// router's own.
func TestRouteMsgBehindLocal(t *testing.T) {
	for _, tc := range []struct {
		prefix, typ string
		table       uint32
		want        bool
	}{
		{"10.1.0.2/32", "", 1001, true},
		{"10.1.0.2/32", "blackhole", 1001, true},
		{"10.1.0.2/32", "", rtTableMain, false},
		{"10.1.0.0/24", "", 1001, false},
		{"2001:db8::1/128", "", 1001, false},
	} {
		r := &Route{Prefix: pfx(tc.prefix), Type: tc.typ, Ifindex: 3, Proto: "local"}
		if got := rtattrs(t, routeMsg(rtmNewRoute, r, tc.table))[rtaPriority]; (got != nil) != tc.want {
			t.Errorf("%+v: metric %x", tc, got)
		}
		if got := rtattrs(t, routeMsg(rtmDelRoute, r, tc.table))[rtaPriority]; got != nil {
			t.Errorf("%+v: the deletion names the metric %x", tc, got)
		}
	}
}

func TestVPNExportNextHopSelf(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}}, &PolicyConfig{})
	p := pfx("2001:db8:7::/48")
	r.v.bgp.addPath(r.ce, prefixNLRI(p), &pathAttrs{Origin: originIGP, ASPath: []asSegment{{asSequence, []uint32{65002}}},
		NextHop: ip("2001:db8::2")}, nil)
	r.m.drain()
	d := r.global.dests[nlri{Fam: famVPNv6, RD: r.v.p.rd, Prefix: p}]
	if d == nil || d.best == nil {
		t.Fatal("no VPNv6 route")
	}
	// to the other PE (an IPv4 session): next hop is our IPv4 address, encoded IPv4-mapped
	a := r.global.exportAttrs(r.pe, d.best)
	if a == nil || a.NextHop != r.pe.local4 {
		t.Fatalf("next hop %+v", a)
	}
	raw := encodeMPUpdate(famVPNv6, a, []nlri{d.best.NLRI}, nil, true, func(nlri) []byte { return d.best.extra })
	u, err := decodeUpdate(raw[bgpHeaderLen:], true)
	if err != nil || u.MPReach.NextHop != r.pe.local4 {
		t.Fatalf("decoded %v %+v", err, u.MPReach)
	}
	if nh := encodeVPNNextHop(famVPNv6, a.NextHop, a.LinkLocal); len(nh) != 24 {
		t.Fatalf("VPNv6 next hop length %d, want 24 (RD + IPv4-mapped IPv6)", len(nh))
	}
}

// The same neighbor in the default table and two VRFs: an incoming connection goes to the
// one of the table it arrived in.
func TestIncomingConnectionStaysInItsVRF(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1"}, &PolicyConfig{})
	bb, _, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	r.m.add(&VRF{cfg: &VRFConfig{Name: "blue"}, p: r.v.p, name: "blue", mrib: bb.mrib, bgp: bb})
	same, only := ip("10.96.10.2"), ip("10.96.10.3")
	add := func(b *BGP, a netip.Addr) *Peer {
		p := &Peer{bgp: b, addr: a}
		b.pmu.Lock()
		defer b.pmu.Unlock()
		if b.peers == nil {
			b.peers = map[netip.Addr]*Peer{}
		}
		b.peers[a] = p
		return p
	}
	def, red, blue := add(r.global, same), add(r.v.bgp, same), add(bb, same)
	defOnly := add(r.global, only)
	dyn := ip("10.96.10.4")
	defDyn := add(r.global, dyn) // of a listen range
	defDyn.dynamic = "10.96.10.0/24"
	redIf := add(r.v.bgp, ifPeerKey("eth2")) // an interface neighbor in red
	blueLL := add(bb, ip("fe80::2%eth2"))
	for _, c := range []struct {
		dev  string
		from netip.Addr
		want *Peer
	}{{"", same, def}, {"red", same, red}, {"blue", same, blue}, {"blue", only, defOnly}, {"red", ip("10.96.10.9"), nil},
		{"", dyn, defDyn}, {"red", dyn, nil}, // a range is not open to the VRFs
		{"red", ip("fe80::2%eth2"), redIf}, {"blue", ip("fe80::2%eth2"), blueLL}} {
		// on the default instance's socket
		if _, got := r.global.peerOn(c.dev, c.from); got != c.want {
			t.Errorf("connection from %s in %q: went to the wrong neighbor (%p, want %p)", c.from, c.dev, got, c.want)
		}
		// on the VRF's own
		if v := r.m.lookup(c.dev); v != nil {
			v.bgp.listenVia = r.global
			if _, got := v.bgp.vrfPeer(c.from); got != c.want {
				t.Errorf("connection from %s to the listener of %q: went to the wrong neighbor (%p, want %p)", c.from, c.dev, got, c.want)
			}
		}
	}
	// the default table's neighbor has a key, and the VRF's listener does not hold it
	var l bgpListener
	if err := l.verify(nil, only, lnKey{Password: "s"}, time.Now()); err == nil {
		t.Error("an unsigned connection through a VRF was accepted for a neighbor with a key")
	}
}
