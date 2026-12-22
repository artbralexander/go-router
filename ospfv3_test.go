package main

// "router ospfv3": model, IOS text, resolution, configure terminal, show and clear.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// What the router shows is what was typed here, line by line.
const ospfv3Text = `router-id 192.0.2.1
!
vrf definition red
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ospfv3 cost 50
 ospfv3 authentication key-chain OSPF
 ospfv3 1 hello-interval 5
 ospfv3 1 dead-interval 20
 ospfv3 1 bfd disable
 ospfv3 1 ipv4 area 0.0.0.0
 ospfv3 1 ipv4 cost 30
 ospfv3 1 ipv4 bfd
 ospfv3 1 ipv6 area 0.0.0.1 instance 7
 ospfv3 1 ipv6 network point-to-point
 ospfv3 1 ipv6 priority 0
 ospfv3 1 ipv6 mtu-ignore
 ospfv3 1 ipv6 authentication null
!
interface eth1
 vrf forwarding red
 ip address 10.1.0.1 255.255.255.0
 ospfv3 9 ipv4 area 0.0.0.0 instance 65
!
router ospfv3 1
 router-id 192.0.2.11
 graceful-restart restart-interval 100
 bfd all-interfaces
 passive-interface default
 no passive-interface eth0
 auto-cost reference-bandwidth 100000
 timers throttle spf 100 200 3000
 max-metric router-lsa on-startup 60
 area 0.0.0.1 stub
 address-family ipv4 unicast
  router-id 192.0.2.12
  passive-interface eth0
  default-information originate always
  distance 115
  maximum-paths 4
  redistribute static metric 20
  area 0.0.0.0 range 10.20.0.0 255.255.0.0 cost 9
 exit-address-family
 address-family ipv6 unicast
  redistribute connected
  area 0.0.0.1 stub no-summary
  area 0.0.0.1 range 2001:db8:1::/48 not-advertise
 exit-address-family
!
router ospfv3 9
 address-family ipv4 unicast vrf red
 exit-address-family
!
key chain OSPF
 key 1
  key-string chainkey1
  cryptographic-algorithm hmac-sha-256
`

func TestOSPFv3ConfigRoundTrip(t *testing.T) {
	c := mustParse(t, ospfv3Text)
	have := strings.Split(renderIOS(c), "\n")
	for _, l := range strings.Split(ospfv3Text, "\n") {
		ok := false
		for i, h := range have {
			if h == l {
				have, ok = have[i:], true // in this order
				break
			}
		}
		if !ok {
			t.Errorf("not shown, or in another place: %q", l)
		}
	}
	js, _ := json.Marshal(c)
	c2, err := parseConfig(js)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(c2) != renderIOS(c) || renderIOS(mustParse(t, renderIOS(c))) != renderIOS(c) {
		t.Error("the round trip changes the configuration")
	}
	if strings.Contains(string(js), `"ospf6"`) {
		t.Error("the resolved instances leak into the model")
	}
}

func TestOSPFv3Resolution(t *testing.T) {
	c := mustParse(t, ospfv3Text)
	v4, v6, red := c.ospf6In("", true), c.ospf6In("", false), c.ospf6In("red", true)
	if v4 == nil || v6 == nil || red == nil || c.ospf6In("red", false) != nil || len(c.igpInstances()) != 2 {
		t.Fatalf("instances %v %v %v", v4, v6, red)
	}
	if got := []string{c.ospf6RouterID("", true).String(), c.ospf6RouterID("", false).String(), c.ospf6RouterID("red", true).String()}; strings.Join(got, " ") != "192.0.2.12 192.0.2.11 192.0.2.1" {
		t.Errorf("router IDs %v", got)
	}
	a, b, r := v4.Interfaces[0], v6.Interfaces[0], red.Interfaces[0]
	if a.Cost != 30 || a.HelloInterval != 5 || a.DeadInterval != 20 || !a.BFD || !a.Passive || a.InstanceID != 64 || a.Network != "" || a.Auth == nil || a.Auth.KeyChain != "OSPF" {
		t.Errorf("IPv4 on eth0: %+v", a)
	}
	if b.Cost != 50 || b.HelloInterval != 5 || b.BFD || b.Passive || b.InstanceID != 7 || b.Network != "point-to-point" || b.Priority == nil || *b.Priority != 0 || !b.MTUIgnore || b.Auth != nil || orStr(b.Area, v6.Area) != "0.0.0.1" {
		t.Errorf("IPv6 on eth0: %+v", b)
	}
	if r.Name != "eth1" || r.InstanceID != 65 || r.Cost != 0 || r.Passive || r.BFD {
		t.Errorf("vrf red: %+v", r)
	}
	if v4.distance() != 115 || v6.distance() != 110 || v4.RefBandwidth != 100000 || v6.SPFThrottle == nil || !v4.GR.restart() || !v6.GR.restart() || red.GR.restart() {
		t.Errorf("process settings: %+v %+v", v4, v6)
	}
	if len(v4.Redistribute) != 1 || v4.Redistribute[0] != "static" || len(v6.Redistribute) != 1 || v6.Redistribute[0] != "connected" || v6.DefaultInfo != nil {
		t.Errorf("redistribution %v %v", v4.Redistribute, v6.Redistribute)
	}
	for _, x := range v6.Areas {
		if x.ID == "0.0.0.1" && (!x.NoSummary || len(x.Ranges) != 1) {
			t.Errorf("area %+v", x)
		}
	}
	// its interfaces open the input firewall and BFD
	if !needBFD(c) {
		t.Error("BFD is not started")
	}
}

func TestOSPFv3ConfigErrors(t *testing.T) {
	base := "router-id 1.1.1.1\nvrf definition red\n"
	for _, x := range []struct{ text, want string }{
		{"interface eth0\n ospfv3 1 ipv4 area 0 instance 3\n", "Invalid"},
		{"interface eth0\n ospfv3 1 ipv6 area 0 instance 64\n", "Invalid"},
		{"interface eth0\n ospfv3 1 ipv6 area 0\n ipv6 ospf 1 area 0\n", "ipv6 router ospf"},
		{"interface eth0\n ospfv3 1 ipv4 area 0\ninterface eth1\n ospfv3 2 ipv4 area 0\n", "one process per address family"},
		{"interface eth0\n ospfv3 1 ipv4 area 0\n ipv6 ospf 1 area 0 instance 64\n", "both use instance 64"},
		{"router ospfv3 1\n address-family ipv4 vrf blue\n", "vrf blue is not defined"},
		{"router ospfv3 1\n address-family ipv4\n  area 0 range 2001:db8::/32\n", "address and mask"},
		{"router ospfv3 1\n address-family ipv6\n  area 0 range 10.0.0.0 255.0.0.0\n", "prefix/length"},
		{"router ospfv3 1\n redistribute static\n", "Invalid"},
		{"interface eth0\n ospfv3 1 ipv4 area 0\n ospfv3 authentication key-chain NONE\n", "not defined"},
		{"key chain MD\n key 1\n  key-string x\n  cryptographic-algorithm md5\ninterface eth0\n ospfv3 1 ipv4 area 0\n ospfv3 authentication key-chain MD\n", "hmac-sha"},
		{"router ospfv3 1\n address-family ipv4 vrf red\n  graceful-restart\n", "default instance only"},
	} {
		_, err := parseIOS(base + x.text)
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q: %v, want %q", x.text, err, x.want)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ospfv3":{"interfaces":[{"name":"eth0","process":1,"family":"ipv4","area":"0.0.0.0","instance_id":3}]}}`)); err == nil || !strings.Contains(err.Error(), "64-95") {
		t.Errorf("JSON with instance 3 for IPv4: %v", err)
	}
	// nothing runs that no line enables
	c := mustParse(t, base+"interface eth0\n ospfv3 cost 10\n ospfv3 1 hello-interval 5\nrouter ospfv3 1\n router-id 2.2.2.2\n")
	if len(c.ospfv3Eff) != 0 {
		t.Errorf("runs: %+v", c.ospfv3Eff)
	}
}

// "ipv6 router ospf" keeps its meaning, whatever its instance ID, and runs beside the
// IPv4 family of "router ospfv3".
func TestOSPFv3BesideIPv6RouterOSPF(t *testing.T) {
	old := "router-id 1.1.1.1\ninterface eth0\n ipv6 ospf 1 area 0.0.0.0 instance 70\n ipv6 ospf cost 7\nipv6 router ospf 1\n redistribute static\n"
	c := mustParse(t, old)
	if o := c.OSPF6; o == nil || o.v4 || o.instanceOf(o.Interfaces[0]) != 70 || o.afCapable() || c.OSPFv3 != nil {
		t.Fatalf("%+v", c.OSPF6)
	}
	wantLines(t, renderIOS(c), " ipv6 ospf 1 area 0.0.0.0 instance 70", " ipv6 ospf cost 7")
	// the instance ID older versions had for the whole process in JSON
	js, err := parseConfig([]byte(`{"router_id":"1.1.1.1","ospf6":{"instance_id":70,"interfaces":[{"name":"eth0"},{"name":"eth1"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if o := js.OSPF6; o.instanceOf(o.Interfaces[0]) != 70 || o.instanceOf(o.Interfaces[1]) != 70 {
		t.Errorf("%+v", o)
	}
	wantLines(t, renderIOS(js), " ipv6 ospf 1 area 0.0.0.0 instance 70")
	c = mustParse(t, strings.Replace(old, " ipv6 ospf cost 7\n", " ipv6 ospf cost 7\n ospfv3 1 ipv4 area 0\n", 1))
	if c.ospf6In("", false) != c.OSPF6 || c.ospf6In("", true) == nil {
		t.Error("the two do not run together")
	}
}

// Changing one family leaves the other one's unit alone; removing it stops only that.
func TestOSPFv3LiveChanges(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\ninterface eth0\n ospfv3 1 ipv6 area 0\nend\n", "eth0", "eth1")
	apply := func(want string, lines ...string) {
		t.Helper()
		g.m.take()
		g.mustApply(t, append(lines, "end")...)
		var got []string
		for _, l := range g.m.take() {
			if strings.Contains(l, "ospf") {
				got = append(got, l)
			}
		}
		if strings.Join(got, ", ") != want {
			t.Errorf("%q: did %q, want %q", lines, got, want)
		}
	}
	shown := func(want bool, lines ...string) {
		t.Helper()
		have := strings.Split(renderIOS(g.r.config()), "\n")
		for _, l := range lines {
			found := false
			for _, h := range have {
				found = found || h == l
			}
			if found != want {
				t.Errorf("%q shown: %v", l, found)
			}
		}
	}
	apply("start ospf6-ipv4", "interface eth0", "ospfv3 1 ipv4 area 0")
	apply("update ospf6-ipv4", "interface eth0", "ospfv3 1 ipv4 cost 20")
	apply("update ospf6, update ospf6-ipv4", "interface eth0", "ospfv3 1 hello-interval 3")
	apply("update ospf6-ipv4", "router ospfv3 1", "address-family ipv4", "redistribute static", "exit-address-family")
	// the other order of the words, another area, an instance: one line each time
	apply("update ospf6-ipv4", "interface eth0", "ospfv3 1 area 2 ipv4")
	shown(true, " ospfv3 1 ipv4 area 0.0.0.2")
	shown(false, " ospfv3 1 ipv4 area 0.0.0.0")
	apply("update ospf6-ipv4", "interface eth0", "ospfv3 1 ipv4 area 2 instance 66")
	shown(true, " ospfv3 1 ipv4 area 0.0.0.2 instance 66")
	shown(false, " ospfv3 1 ipv4 area 0.0.0.2")
	// the family goes with its interface lines
	apply("stop ospf6-ipv4", "router ospfv3 1", "no address-family ipv4")
	shown(false, " ospfv3 1 ipv4 area 0.0.0.2 instance 66", " address-family ipv4 unicast", " ospfv3 1 ipv4 cost 20")
	shown(true, " ospfv3 1 ipv6 area 0.0.0.0", " ospfv3 1 hello-interval 3", " address-family ipv6 unicast")
	apply("stop ospf6", "no router ospfv3 1")
	if c := g.r.config(); c.OSPFv3 != nil {
		t.Errorf("left behind: %s", marshal(c.OSPFv3))
	}
}

// "redistribute ospfv3 N" is "redistribute ospf6", with every option, and N is checked.
func TestRedistributeOSPFv3(t *testing.T) {
	const v3 = "router ospfv3 1\n address-family ipv4 unicast\nrouter ospfv3 2\n address-family ipv4 unicast vrf red\n address-family ipv6 unicast\n"
	base := "router-id 1.1.1.1\nvrf definition red\nroute-map M permit 10\n"
	for _, x := range []struct{ block, line, shown, bad string }{
		{"router ospf 1\n", "redistribute ospfv3 1 metric 5 metric-type 1 route-map M", "redistribute ospf6 metric 5 metric-type 1 route-map M", "redistribute ospfv3 2"}, // process 2 has no IPv4 there
		{"router isis\n net 49.0001.0000.0000.0001.00\n is-type level-1-2\n", "redistribute ospfv3 1 level-1 metric 7", "redistribute ospf6 level-1 metric 7", "redistribute ospfv3 3"},
		{"router bgp 65000\n address-family ipv4 unicast\n", " redistribute ospfv3 2 route-map M", " redistribute ospf6 route-map M", "redistribute ospfv3 9"},
		{"router bgp 65000\n address-family ipv4 vrf red\n", " redistribute ospfv3 2", " redistribute ospf6", "redistribute ospfv3 1"},
		{"router ospf 2 vrf red\n", "redistribute ospfv3 2", "redistribute ospf6", "redistribute ospfv3 1"},
	} {
		c := mustParse(t, base+v3+x.block+" "+x.line+"\n")
		text := renderIOS(c)
		wantLines(t, text, " "+x.shown)
		if back := renderIOS(mustParse(t, text)); back != text {
			t.Errorf("round trip:\n%s\n---\n%s", text, back)
		}
		if old := renderIOS(mustParse(t, base+v3+x.block+" "+strings.Replace(x.line, "ospfv3 "+strings.Fields(x.line)[2], "ospf6", 1)+"\n")); old != text {
			t.Errorf("ospf6 means something else:\n%s\n---\n%s", old, text)
		}
		in := " "
		if strings.HasPrefix(x.line, " ") {
			in = "  "
		}
		if _, err := parseIOS(base + v3 + x.block + in + x.bad + "\n"); err == nil || !strings.Contains(err.Error(), "the OSPFv3 process there is") {
			t.Errorf("%s: %v", x.bad, err)
		}
		// no OSPFv3 there yet: accepted, as on IOS; "ipv6 router ospf N" does not keep its N
		mustParse(t, base+x.block+in+x.bad+"\n")
		mustParse(t, base+"ipv6 router ospf 5\n"+x.block+in+x.bad+"\n")
	}
	// an interface line is enough to have the process
	if _, err := parseIOS(base + "interface eth0\n ospfv3 4 ipv4 area 0\nrouter ospf 1\n redistribute ospfv3 1\n"); err == nil {
		t.Error("process 4 taken for 1")
	}
}

func TestRedistributeOSPFv3Typed(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nrouter ospfv3 1\n address-family ipv4 unicast\nend\n", "eth0")
	has := func(line string, want bool) {
		t.Helper()
		if strings.Contains(renderIOS(g.r.config()), "\n "+line+"\n") != want {
			t.Errorf("%q shown: %v\n%s", line, !want, renderIOS(g.r.config()))
		}
	}
	g.mustApply(t, "router ospf 1", "redistribute ospfv3 1 metric 5", "end")
	has("redistribute ospf6 metric 5", true)
	g.mustApply(t, "router ospf 1", "redistribute ospfv3 1 metric 6", "end") // replaces it
	has("redistribute ospf6 metric 6", true)
	has("redistribute ospf6 metric 5", false)
	if got := g.session(t, "router ospf 1", "redistribute ospfv3 2", "end"); !strings.Contains(got, "the OSPFv3 process there is 1") {
		t.Errorf("process 2: %q", got)
	}
	has("redistribute ospf6 metric 6", true)
	g.mustApply(t, "router ospf 1", "no redistribute ospfv3 1", "end")
	has("redistribute ospf6 metric 6", false)
	g.mustApply(t, "router ospf 1", "redistribute ospf6", "end")
	has("redistribute ospf6", true)
}

// Areas take the shown spelling before they are compared, and an option of an area can go
// without its type, as under "router ospf" (ospf_cli.go).
func TestOSPFv3AreaSpelling(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nrouter ospfv3 1\n address-family ipv4 unicast\nend\n", "eth0")
	g.mustApply(t, "router ospfv3 1", "area 1 stub no-summary", "address-family ipv4", "area 2 nssa", "maximum-paths 2", "end")
	g.mustApply(t, "interface eth0", "ospfv3 1 area 1 ipv4", "end")
	g.mustApply(t, "router ospfv3 1", "no area 1 stub no-summary", "address-family ipv4", "no area 2 nssa", "end")
	text := renderIOS(g.r.config())
	wantLines(t, text, " area 0.0.0.1 stub", "  maximum-paths 2")
	if strings.Contains(text, "0.0.0.2") || strings.Contains(text, "no-summary") {
		t.Error(text)
	}
	if o := g.r.config().ospf6In("", true); o.maxPaths() != 2 {
		t.Errorf("maximum paths %d", o.maxPaths())
	}
	g.mustApply(t, "interface eth0", "no ospfv3 1 ipv4 area 1", "end")
	if text := renderIOS(g.r.config()); strings.Contains(text, "ospfv3 1 ipv4 area") {
		t.Error(text)
	}
}

func TestOSPFv3ShowAndClear(t *testing.T) {
	v4 := OSPFv3Instance{OSPF6Status: OSPF6Status{RouterID: "192.168.12.1", Process: 1, Family: "ipv4", Instance: 64,
		Interfaces: []OSPF6IfaceStatus{{OSPFIfaceStatus: OSPFIfaceStatus{Name: "eth1", Address: "fe80::1", Area: "0.0.0.0", State: "BDR", Type: "broadcast", Cost: 10, DR: "192.168.12.2", BDR: "192.168.12.1", Nbrs: 1}, ID: 3, Instance: 64, Priority: 1, Hello: 10, Dead: 40}},
		Neighbors:  []OSPF6NeighborStatus{{OSPFNeighborStatus: OSPFNeighborStatus{RouterID: "192.168.12.2", Address: "fe80::2", Interface: "eth1", Priority: 1, State: "Full", Role: "DR", DeadIn: "35s"}, IfaceID: 4, NextHop: "192.168.12.2"}},
		LSDB:       []OSPF6LSAStatus{{Type: "Router", Code: lsa6Router, ID: "0", Adv: "192.168.12.1", Scope: "area 0.0.0.0", Seq: "80000001", OSPF6LSABody: OSPF6LSABody{Count: 1, Bits: "B"}}}}}
	red := v4
	red.VRF = "red"
	c, out := newStatusCLI(t, map[string]any{"/api/ospfv3": []OSPFv3Instance{v4, red}})
	got := cliRun(t, c, out, "show ospfv3 1 ipv4 vrf * neighbor")
	wantLines(t, got, "          OSPFv3 1 address-family ipv4 (router-id 192.168.12.1)", "          OSPFv3 1 address-family ipv4 vrf red (router-id 192.168.12.1)", "Neighbor ID ", "FULL/DR", "Interface ID")
	wantLines(t, cliRun(t, c, out, "show ospfv3 neighbor detail"), "link-local address fe80::2", "Next hop of routes through it: 192.168.12.2")
	wantLines(t, cliRun(t, c, out, "show ospfv3 interface eth1"), "Link Local Address fe80::1, Interface ID 3", "Area 0.0.0.0, Process ID 1, Instance ID 64, Router ID 192.168.12.1", "Network Type BROADCAST, Cost: 10")
	wantLines(t, cliRun(t, c, out, "show ospfv3 ipv4 interface brief"), "Nbrs F/C", "1/1")
	wantLines(t, cliRun(t, c, out, "show ospfv3 1 database"), "Router Link States (area 0.0.0.0)", "0x80000001")
	wantLines(t, cliRun(t, c, out, "show ospfv3"), "OSPFv3 1 address-family ipv4 vrf red", "Routing Process \"ospfv3 1\" with ID 192.168.12.1")
	if got := cliRun(t, c, out, "show ospfv3 interface eth9"); strings.Contains(got, "eth1") {
		t.Errorf("another interface: %s", got)
	}
}

func TestOSPFv3API(t *testing.T) {
	mk := func(v4 bool, pid int) *OSPF6 {
		o, err := newOSPF6(&OSPF6Config{Area: "0.0.0.0", v3: true, v4: v4, Process: pid, Redistribute: []string{"static"}}, ip("1.1.1.1"), newMainRIB(nil))
		if err != nil {
			t.Fatal(err)
		}
		o.log = discardLogger()
		return o
	}
	r := &Router{ospf6: mk(false, 0), ospf6v4: mk(true, 5), vrfIGPs: map[string]*vrfIGP{"red": {ospf6v4: mk(true, 7)}}}
	mux := http.NewServeMux()
	r.ospfv3API(mux)
	ask := func(method, path string) (int, string) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w.Code, w.Body.String()
	}
	for q, want := range map[string]int{"": 2, "?af=ipv4": 1, "?process=1": 1, "?process=5&af=ipv4": 1, "?vrf=*": 3, "?vrf=red": 1, "?vrf=red&af=ipv6": 0, "?process=9": 0} {
		code, body := ask("GET", "/api/ospfv3"+q)
		var l []OSPFv3Instance
		_ = json.Unmarshal([]byte(body), &l)
		if len(l) != want || (want == 0) != (code == 404) {
			t.Errorf("%q: %d instances, code %d", q, len(l), code)
		}
	}
	if code, _ := ask("GET", "/api/ospfv3?af=ipx"); code != 400 {
		t.Errorf("bad family: %d", code)
	}
	if code, _ := ask("GET", "/api/ospfv3/clear?what=process"); code != 400 {
		t.Errorf("GET clears: %d", code)
	}
	r.ospf6v4.mrib.Set(&Route{Prefix: netip.MustParsePrefix("10.5.0.0/16"), Proto: "static", Distance: 1, Ifindex: 3})
	for _, what := range []string{"redistribution", "force-spf", "process"} {
		if code, body := ask("POST", "/api/ospfv3/clear?af=ipv4&what="+what); code != 200 || !strings.Contains(body, `"cleared":1`) && !strings.Contains(body, `"cleared": 1`) {
			t.Errorf("%s: %d %s", what, code, body)
		}
	}
	if len(r.ospf6v4.redist) != 1 {
		t.Errorf("redistribution was not read again: %v", r.ospf6v4.redist)
	}
	if code, _ := ask("POST", "/api/ospfv3/clear?what=everything"); code != 400 {
		t.Errorf("unknown action: %d", code)
	}
}

// The input firewall opens OSPF over IPv6 and BFD where only the IPv4 family runs.
func TestOSPFv3FirewallAllows(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\ninterface eth1\n ospfv3 1 ipv4 area 0\n ospfv3 1 bfd\nfirewall\n input-policy drop\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(controlPlaneRules(c), "\n")
	for _, want := range []string{`iifname { "eth1" } meta nfproto ipv6 meta l4proto 89`, "udp dport { 3784, 3785, 4784 }"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
}
