package main

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const igpVRFText = `hostname pe1
router-id 10.255.0.1
vrf definition red
 rd 65000:1
 route-target both 65000:1
!
interface eth1
 ip address 10.0.1.1 255.255.255.0
 ip ospf 1 area 0
 ipv6 ospf 1 area 0
 ip router isis
!
interface eth2
 vrf forwarding red
 ip address 10.0.2.1 255.255.255.0
 ip ospf 2 area 0.0.0.1
 ip ospf cost 30
 ipv6 ospf 3 area 0
 ip router isis CUST
!
interface eth3
 vrf forwarding red
 ip address 10.0.3.1 255.255.255.0
 ip ospf 2 area 0.0.0.1
!
router ospf 1
 redistribute connected
!
router ospf 2 vrf red
 router-id 10.255.1.1
 passive-interface eth3
 redistribute bgp
!
ipv6 router ospf 1
!
ipv6 router ospf 3 vrf red
 router-id 10.255.1.1
!
router isis
 net 49.0001.0000.0000.0001.00
!
router isis CUST vrf red
 net 49.0002.0000.0000.0001.00
!
router bgp 65000
 address-family ipv4 vrf red
  redistribute ospf
  redistribute isis
 exit-address-family
`

func TestIGPVRFParse(t *testing.T) {
	c, err := parseIOS(igpVRFText)
	if err != nil {
		t.Fatal(err)
	}
	if c.OSPF == nil || len(c.OSPF.Interfaces) != 1 || c.OSPF.Interfaces[0].Name != "eth1" {
		t.Fatalf("default ospf: %+v", c.OSPF)
	}
	red := c.vrfConf("red")
	o := red.OSPF
	if o == nil || o.Process != 2 || o.RouterID != "10.255.1.1" || o.Area != "0.0.0.1" || len(o.Interfaces) != 2 {
		t.Fatalf("vrf ospf: %+v", o)
	}
	for _, ic := range o.Interfaces {
		switch ic.Name {
		case "eth2":
			if ic.Cost != 30 || ic.Passive {
				t.Errorf("eth2: %+v", ic)
			}
		case "eth3":
			if !ic.Passive {
				t.Errorf("eth3 not passive: %+v", ic)
			}
		default:
			t.Errorf("unexpected interface %s", ic.Name)
		}
	}
	if o.Redistribute[0] != "bgp" || len(c.OSPF.Redistribute) != 1 || c.OSPF.Redistribute[0] != "connected" {
		t.Errorf("redistribute: vrf %v default %v", o.Redistribute, c.OSPF.Redistribute)
	}
	if o6 := red.OSPF6; o6 == nil || o6.Process != 3 || len(o6.Interfaces) != 1 || o6.Interfaces[0].Name != "eth2" {
		t.Fatalf("vrf ospf6: %+v", red.OSPF6)
	}
	if len(c.OSPF6.Interfaces) != 1 || c.OSPF6.Interfaces[0].Name != "eth1" {
		t.Fatalf("default ospf6: %+v", c.OSPF6)
	}
	if s := red.ISIS; s == nil || s.Tag != "CUST" || s.NET != "49.0002.0000.0000.0001.00" || len(s.Interfaces) != 1 || s.Interfaces[0].Name != "eth2" {
		t.Fatalf("vrf isis: %+v", red.ISIS)
	}
	if len(c.ISIS.Interfaces) != 1 || c.ISIS.Interfaces[0].Name != "eth1" {
		t.Fatalf("default isis: %+v", c.ISIS)
	}
	if c.RouterID != "10.255.0.1" {
		t.Errorf("a vrf router-id changed the global one: %s", c.RouterID)
	}
	if rd := red.BGP.Redistribute; len(rd) != 2 {
		t.Errorf("vrf bgp redistribute: %v", rd)
	}
}

func TestIGPVRFRoundTrip(t *testing.T) {
	c, err := parseIOS(igpVRFText)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, want := range []string{"router ospf 2 vrf red\n router-id 10.255.1.1", "ipv6 router ospf 3 vrf red",
		"router isis CUST vrf red", " ip ospf 2 area 0.0.0.1", " ipv6 ospf 3 area 0.0.0.0", "router ospf 1\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering lacks %q:\n%s", want, text)
		}
	}
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := marshal(c), marshal(c2); a != b {
		t.Fatalf("round trip differs:\n%s\n%s\n%s", text, a, b)
	}
}

// FRR's forms: no process ID, and an IS-IS instance without a tag.
func TestIGPVRFFRRForms(t *testing.T) {
	text := `router-id 10.255.0.1
vrf definition blue
!
interface eth2
 vrf forwarding blue
 ip address 10.0.2.1 255.255.255.0
 ip ospf 1 area 0
 ip router isis
!
router ospf vrf blue
!
router isis vrf blue
 net 49.0002.0000.0000.0001.00
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.OSPF != nil || c.ISIS != nil {
		t.Fatalf("default instances made from vrf interfaces: %+v %+v", c.OSPF, c.ISIS)
	}
	v := c.vrfConf("blue")
	if v.OSPF == nil || len(v.OSPF.Interfaces) != 1 || v.ISIS == nil || v.ISIS.Tag != "" || len(v.ISIS.Interfaces) != 1 {
		t.Fatalf("vrf instances: %+v %+v", v.OSPF, v.ISIS)
	}
	out := renderIOS(c)
	if !strings.Contains(out, "router ospf vrf blue") || !strings.Contains(out, "router isis vrf blue") {
		t.Fatalf("rendering:\n%s", out)
	}
	c2, err := parseIOS(out)
	if err != nil || marshal(c) != marshal(c2) {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
}

// A configuration from before instances in VRFs: OSPF on a VRF member with only the
// default process. It must load as it did, into the default instance.
func TestIGPVRFOldConfigUnchanged(t *testing.T) {
	text := `router-id 10.255.0.1
vrf definition red
!
interface eth2
 vrf forwarding red
 ip address 10.0.2.1 255.255.255.0
 ip ospf 1 area 0
!
router ospf 1
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.OSPF == nil || len(c.OSPF.Interfaces) != 1 || c.vrfConf("red").OSPF != nil {
		t.Fatalf("old configuration changed meaning: %+v %+v", c.OSPF, c.vrfConf("red").OSPF)
	}
	// and the JSON form of it still validates
	data, _ := json.Marshal(c)
	if _, err := parseConfig(data); err != nil {
		t.Fatal(err)
	}
}

// "vrf forwarding" after the IGP lines (configure terminal appends it at the end of
// the block): the interface still lands in the VRF's instance.
func TestIGPVRFLateVRFForwarding(t *testing.T) {
	text := `router-id 10.255.0.1
vrf definition red
!
interface eth2
 ip address 10.0.2.1 255.255.255.0
 ip ospf 7 area 0.0.0.5
 vrf forwarding red
!
router ospf 7 vrf red
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.OSPF != nil {
		t.Fatalf("default instance left: %+v", c.OSPF)
	}
	if o := c.vrfConf("red").OSPF; o == nil || o.Area != "0.0.0.5" || len(o.Interfaces) != 1 {
		t.Fatalf("vrf instance: %+v", o)
	}
}

func TestIGPVRFValidation(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"router_id":  "10.255.0.1",
			"interfaces": []any{map[string]any{"name": "eth1", "addresses": []string{"10.0.1.1/24"}}, map[string]any{"name": "eth2", "vrf": "red", "addresses": []string{"10.0.2.1/24"}}},
			"vrfs":       []any{map[string]any{"name": "red"}},
		}
	}
	setVRF := func(m map[string]any, k string, v any) map[string]any {
		m["vrfs"].([]any)[0].(map[string]any)[k] = v
		return m
	}
	cases := []struct {
		name string
		cfg  map[string]any
		err  string
	}{
		{"ok", setVRF(base(), "ospf", map[string]any{"process": 2, "interfaces": []any{map[string]any{"name": "eth2"}}}), ""},
		{"interface of the default table", setVRF(base(), "ospf", map[string]any{"interfaces": []any{map[string]any{"name": "eth1"}}}), "is in the default table"},
		{"ldp sync", setVRF(base(), "ospf", map[string]any{"mpls_ldp_sync": true}), "mpls ldp sync"},
		{"graceful restart", setVRF(base(), "ospf6", map[string]any{"graceful_restart": map[string]any{"restart": true}}), "graceful restart"},
		{"bad router id", setVRF(base(), "ospf", map[string]any{"router_id": "x"}), "router-id"},
		{"bad area", setVRF(base(), "ospf", map[string]any{"area": "nope"}), "area"},
		{"isis interface elsewhere", setVRF(base(), "isis", map[string]any{"net": "49.0001.0000.0000.0001.00", "interfaces": []any{map[string]any{"name": "eth1"}}}), "is in the default table"},
		{"bgp redistributes ospf", setVRF(base(), "bgp", map[string]any{"redistribute": []string{"ospf", "isis", "ospf6"}}), ""},
	}
	for _, tc := range cases {
		cfg := tc.cfg
		if tc.name == "bgp redistributes ospf" {
			cfg["bgp"] = map[string]any{"asn": 65000}
		}
		data, _ := json.Marshal(cfg)
		_, err := parseConfig(data)
		switch {
		case tc.err == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: want error with %q, got %v", tc.name, tc.err, err)
		}
	}
}

func TestIGPVRFRouterLines(t *testing.T) {
	in := igpInstance{VRF: "red", OSPF: &OSPFConfig{Process: 4}, OSPF6: &OSPF6Config{}, ISIS: &ISISConfig{Tag: "T"}}
	for got, want := range map[string]string{
		in.routerLine("router ospf"):            "router ospf 4 vrf red",
		in.routerLine("ipv6 router ospf"):       "ipv6 router ospf vrf red",
		in.routerLine("router isis"):            "router isis T vrf red",
		igpInstance{}.routerLine("router ospf"): "router ospf 1",
		igpInstance{}.routerLine("router isis"): "router isis",
		in.ospfProc(4):                          "4",
		in.ospfProc(0):                          "1",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestIGPVRFAPISelectsInstance(t *testing.T) {
	r := &Router{}
	def := &OSPF{}
	red := &OSPF{vrf: "red"}
	r.vrfIGPOf("red").ospf = red
	pick := func(h *vrfIGP) *OSPF { return h.ospf }
	for q, want := range map[string]*OSPF{"/api/ospf": def, "/api/ospf?vrf=red": red, "/api/ospf?vrf=blue": nil} {
		got, _ := igpFor(r, httptest.NewRequest("GET", q, nil), def, pick)
		if got != want {
			t.Errorf("%s: got %p, want %p", q, got, want)
		}
	}
	if igpNotConfigured("ospf", "blue") != "ospf not configured in vrf blue" {
		t.Error(igpNotConfigured("ospf", "blue"))
	}
}

// The VRF's unit does not see its IGP instances: they have their own units, and a
// change to them must not reconfigure the VRF's BGP.
func TestIGPVRFNotInVRFSpec(t *testing.T) {
	c, err := parseIOS(igpVRFText)
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{st: newUnitState()}
	s := r.vrfSpecOf(c, "red")
	if s.V.OSPF != nil || s.V.OSPF6 != nil || s.V.ISIS != nil {
		t.Fatal("vrf spec carries the IGP instances")
	}
	if c.vrfConf("red").OSPF == nil {
		t.Fatal("vrfSpecOf changed the configuration")
	}
}

func TestIGPVRFUnits(t *testing.T) {
	c, err := parseIOS(igpVRFText)
	if err != nil {
		t.Fatal(err)
	}
	r := &Router{}
	us := r.vrfIGPUnits("red")
	names := map[string]bool{}
	for _, u := range us {
		names[u.name] = true
		if u.name == "ospf6-ipv4 vrf red" {
			if u.spec(c) != nil {
				t.Errorf("%s runs without \"router ospfv3\"", u.name)
			}
		} else if u.spec(c) == nil {
			t.Errorf("%s: not configured", u.name)
		}
		if len(u.deps) != 1 || u.deps[0] != "vrf red" {
			t.Errorf("%s: deps %v", u.name, u.deps)
		}
	}
	if !names["ospf vrf red"] || !names["ospf6 vrf red"] || !names["isis vrf red"] {
		t.Fatalf("units: %v", names)
	}
	// a router-id of the instance restarts it
	c2, _ := parseIOS(strings.Replace(igpVRFText, "router-id 10.255.1.1\n passive", "router-id 10.255.1.2\n passive", 1))
	if why := us[0].restart(c, c2); why != "the router ID changed" {
		t.Errorf("restart reason %q", why)
	}
}

func TestIGPVRFFirewallAndBFD(t *testing.T) {
	c, err := parseIOS(strings.Replace(igpVRFText, " ip ospf cost 30\n", " ip ospf cost 30\n ip ospf bfd\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	if !needBFD(c) {
		t.Error("BFD on a vrf instance's interface does not start BFD")
	}
	a := &allowList{c: c, seen: map[string]bool{}}
	a.protocols()
	all := strings.Join(a.lines, "\n")
	if !strings.Contains(all, `"eth2"`) || !strings.Contains(all, `"red"`) {
		t.Errorf("firewall allow rules miss the vrf instance's interface:\n%s", all)
	}
}

func TestIGPVRFNegateTakesOnlyItsInterfaces(t *testing.T) {
	lines := func(s *cfgSession, iface string) string {
		for _, l := range s.tree {
			if l.text == "interface "+iface {
				var out []string
				for _, c := range l.children {
					out = append(out, c.text)
				}
				return strings.Join(out, "|")
			}
		}
		return ""
	}
	remove := func(router string) *cfgSession {
		s := &cfgSession{tree: parseCfgTree(igpVRFText)}
		s.tree = slices.DeleteFunc(s.tree, func(l *cfgLine) bool { return l.text == router })
		s.negateIGPInterfaces(strings.Join(strings.Fields(router)[:2], " "), strings.Fields(router), func(t string) bool { return strings.HasPrefix(t, "ip ospf ") })
		return s
	}
	s := remove("router ospf 2 vrf red")
	if l := lines(s, "eth2"); strings.Contains(l, "ip ospf") || !strings.Contains(l, "ipv6 ospf 3") {
		t.Errorf("eth2 after no router ospf 2 vrf red: %s", l)
	}
	if l := lines(s, "eth1"); !strings.Contains(l, "ip ospf 1 area 0") {
		t.Errorf("eth1 lost its default instance line: %s", l)
	}
	s = remove("router ospf 1")
	if l := lines(s, "eth1"); strings.Contains(l, "ip ospf") {
		t.Errorf("eth1 after no router ospf 1: %s", l)
	}
	if l := lines(s, "eth2"); !strings.Contains(l, "ip ospf 2 area") {
		t.Errorf("eth2 lost its vrf instance line: %s", l)
	}
}

// "ip ospf cost" without an area on a VRF member: settings only, in the VRF's
// instance, and inactive there as in the default one.
func TestIGPVRFSettingsOnlyInterfaceStaysInactive(t *testing.T) {
	c, err := parseIOS(`router-id 10.255.0.1
vrf definition red
!
interface eth2
 vrf forwarding red
 ip address 10.0.2.1 255.255.255.0
 ip ospf cost 40
!
interface eth3
 vrf forwarding red
 ip address 10.0.3.1 255.255.255.0
 ip ospf 2 area 0.0.0.4
!
router ospf 2 vrf red
`)
	if err != nil {
		t.Fatal(err)
	}
	o := c.vrfConf("red").OSPF
	if o == nil || len(o.Interfaces) != 2 || c.OSPF != nil {
		t.Fatalf("instances: %+v %+v", o, c.OSPF)
	}
	for _, ic := range o.Interfaces {
		if ic.Name == "eth2" && (!ic.Inactive || ic.Cost != 40) || ic.Name == "eth3" && ic.Inactive {
			t.Errorf("%s: %+v", ic.Name, ic)
		}
	}
}
