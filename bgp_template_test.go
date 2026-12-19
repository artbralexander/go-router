package main

import (
	"reflect"
	"strings"
	"testing"
)

const bgpTemplateIOS = `router-id 1.1.1.1
route-map IN permit 10
route-map OUT permit 10
route-map BASEIN permit 10
router bgp 65000
 template peer-session BASE
  remote-as 65000
  timers 10 30
  password basepw
 exit-peer-session
 template peer-session IBGP
  update-source 10.0.0.1
  timers 5 15
  inherit peer-session BASE
 exit-peer-session
 template peer-policy COMMON
  route-map BASEIN in
  soft-reconfiguration inbound
 exit-peer-policy
 template peer-policy LOW
  weight 100
 exit-peer-policy
 template peer-policy HIGH
  weight 200
 exit-peer-policy
 template peer-policy RR
  route-reflector-client
  route-map IN in
  inherit peer-policy COMMON 10
  inherit peer-policy LOW 5
  inherit peer-policy HIGH 20
 exit-peer-policy
 neighbor 10.0.0.2 inherit peer-session IBGP
 neighbor 10.0.0.2 inherit peer-policy RR
 neighbor 10.0.0.3 remote-as 65003
 neighbor 10.0.0.3 timers 1 3
 neighbor 10.0.0.3 route-map OUT out
 neighbor 10.0.0.3 inherit peer-session IBGP
 address-family ipv4 unicast
  neighbor 10.0.0.3 inherit peer-policy COMMON
 exit-address-family
end
`

func TestBGPTemplateIOS(t *testing.T) {
	c, err := parseIOS(bgpTemplateIOS)
	if err != nil {
		t.Fatal(err)
	}
	bg := c.BGP
	if len(bg.SessionTemplates) != 2 || len(bg.PolicyTemplates) != 4 || bg.SessionTemplates["IBGP"].Inherit != "BASE" {
		t.Fatalf("%+v %+v", bg.SessionTemplates, bg.PolicyTemplates)
	}
	if n := bg.Neighbors[1]; n.InheritPolicy != "COMMON" || n.InheritSession != "IBGP" {
		t.Fatalf("%+v", n)
	}
	e := bg.effective(bg.Neighbors[0])
	// direct template wins over the one it inherits; inherited fills the rest
	if e.RemoteAS != 65000 || e.Keepalive != 5 || e.HoldTime != 15 || e.Password != "basepw" || e.LocalAddress != "10.0.0.1" {
		t.Errorf("session: %+v", e)
	}
	// policy: own route-map beats COMMON's; seq 20 (HIGH) beats seq 5 (LOW); COMMON adds soft-reconfiguration
	if !e.RRClient || e.RouteMapIn != "IN" || e.Weight != 200 || !e.SoftReconfigIn {
		t.Errorf("policy: %+v", e)
	}
	e = bg.effective(bg.Neighbors[1])
	// the neighbor's own lines beat every template
	if e.RemoteAS != 65003 || e.Keepalive != 1 || e.HoldTime != 3 || e.RouteMapOut != "OUT" || e.RouteMapIn != "BASEIN" || e.Password != "basepw" {
		t.Errorf("neighbor 3: %+v", e)
	}
	text := renderIOS(c)
	for _, l := range []string{" template peer-session IBGP\n  update-source 10.0.0.1\n  timers 5 15\n  inherit peer-session BASE\n exit-peer-session\n",
		"  inherit peer-policy HIGH 20\n", " neighbor 10.0.0.2 inherit peer-session IBGP\n", " neighbor 10.0.0.3 inherit peer-policy COMMON\n",
		"  remote-as 65000\n", "  soft-reconfiguration inbound\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c, d) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	if renderIOS(d) != text {
		t.Error("render not stable")
	}
}

func TestBGPTemplateValidation(t *testing.T) {
	for _, bad := range []string{
		// undefined template
		"router bgp 65000\n neighbor 10.0.0.2 remote-as 1\n neighbor 10.0.0.2 inherit peer-session X\n",
		"router bgp 65000\n neighbor 10.0.0.2 remote-as 1\n neighbor 10.0.0.2 inherit peer-policy X\n",
		// loop
		"router bgp 65000\n template peer-session A\n  inherit peer-session B\n exit-peer-session\n template peer-session B\n  inherit peer-session A\n exit-peer-session\n",
		"router bgp 65000\n template peer-policy A\n  inherit peer-policy A 10\n exit-peer-policy\n",
		// a peer-group member cannot inherit
		"router bgp 65000\n template peer-session S\n  remote-as 1\n exit-peer-session\n neighbor G peer-group\n neighbor G remote-as 1\n neighbor 10.0.0.2 peer-group G\n neighbor 10.0.0.2 inherit peer-session S\n",
		// remote-as must come from somewhere
		"router bgp 65000\n template peer-session S\n  timers 1 3\n exit-peer-session\n neighbor 10.0.0.2 inherit peer-session S\n",
		// policy commands are not session commands
		"router bgp 65000\n template peer-session S\n  route-map X in\n exit-peer-session\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad + "end\n"); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	// JSON: a session template carrying a policy setting
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","bgp":{"asn":1,"neighbors":[],"session_templates":{"S":{"route_map_in":"X"}}}}`)); err == nil {
		t.Error("policy field in a session template accepted")
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","bgp":{"asn":1,"neighbors":[],"policy_templates":{"P":{"password":"x"}}}}`)); err == nil {
		t.Error("session field in a policy template accepted")
	}
	// depth: eight chained session templates are refused
	s := "router-id 1.1.1.1\nrouter bgp 65000\n"
	for i := 0; i < 8; i++ {
		s += " template peer-session T" + string(rune('0'+i)) + "\n"
		if i < 7 {
			s += "  inherit peer-session T" + string(rune('1'+i)) + "\n"
		} else {
			s += "  remote-as 1\n"
		}
		s += " exit-peer-session\n"
	}
	if _, err := parseIOS(s + "end\n"); err == nil {
		t.Error("eight levels accepted")
	}
}

// Changing a template is evaluated per neighbor: a policy change updates its users in
// place, a session change resets only the neighbors that inherit it.
func TestBGPTemplateLiveChanges(t *testing.T) {
	c, err := parseIOS(bgpTemplateIOS)
	if err != nil {
		t.Fatal(err)
	}
	if r := bgpRestartReason(c.BGP, c.BGP); r != "" {
		t.Fatal(r)
	}
	edit := func(f func(bg *BGPConfig)) (policy, reset map[string]bool) {
		d, _ := parseIOS(bgpTemplateIOS)
		f(d.BGP)
		if r := bgpRestartReason(c.BGP, d.BGP); r != "" {
			t.Fatalf("template change restarts BGP: %s", r)
		}
		policy, reset = map[string]bool{}, map[string]bool{}
		was, now := effectiveNeighbors(c.BGP), effectiveNeighbors(d.BGP)
		for a, n := range was {
			m := now[a]
			switch {
			case !jsonEqual(neighborPolicy(n), neighborPolicy(m)):
				reset[a.String()] = true
			case !jsonEqual(n, m):
				policy[a.String()] = true
			}
		}
		return
	}
	policy, reset := edit(func(bg *BGPConfig) {
		x := bg.PolicyTemplates["COMMON"]
		x.RouteMapIn = "OUT"
		bg.PolicyTemplates["COMMON"] = x
	})
	// 10.0.0.2 has its own route-map in: unaffected; 10.0.0.3 takes COMMON's
	if len(reset) != 0 || !policy["10.0.0.3"] || policy["10.0.0.2"] {
		t.Errorf("COMMON route-map: policy %v reset %v", policy, reset)
	}
	policy, reset = edit(func(bg *BGPConfig) {
		x := bg.SessionTemplates["BASE"]
		x.Password = "newpw"
		bg.SessionTemplates["BASE"] = x
	})
	if !reset["10.0.0.2"] || !reset["10.0.0.3"] || len(policy) != 0 {
		t.Errorf("BASE password: policy %v reset %v", policy, reset)
	}
	policy, reset = edit(func(bg *BGPConfig) {
		x := bg.SessionTemplates["BASE"]
		x.Keepalive, x.HoldTime = 20, 60 // both users override the timers
		bg.SessionTemplates["BASE"] = x
	})
	if len(reset)+len(policy) != 0 {
		t.Errorf("overridden timers: policy %v reset %v", policy, reset)
	}
	// switching a neighbor to an equivalent template is an in-place update at most
	_, reset = edit(func(bg *BGPConfig) {
		bg.PolicyTemplates["COPY"] = bg.PolicyTemplates["RR"]
		bg.Neighbors[0].InheritPolicy = "COPY"
	})
	if len(reset) != 0 {
		t.Errorf("equivalent template: reset %v", reset)
	}
	if u := c.BGP.templateUsers("policy", "COMMON"); len(u) != 2 {
		t.Errorf("COMMON users %v", u)
	}
	if u := c.BGP.templateUsers("session", "BASE"); len(u) != 2 {
		t.Errorf("BASE users %v", u)
	}
}

// configure terminal: template modes, exit-peer-session, no forms.
func TestCLIBGPTemplate(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.mustApply(t, "router bgp 65000", "template peer-session S", "remote-as 65001", "timers 3 9", "exit-peer-session",
		"template peer-policy P", "weight 50", "exit-peer-policy",
		"neighbor 10.0.0.2 inherit peer-session S", "neighbor 10.0.0.2 inherit peer-policy P", "end")
	bg := e.r.config().BGP
	if eff := bg.effective(bg.Neighbors[0]); eff.RemoteAS != 65001 || eff.Weight != 50 || eff.HoldTime != 9 {
		t.Fatalf("%+v", eff)
	}
	e.mustApply(t, "router bgp 65000", "template peer-session S", "no timers 3 9", "end")
	bg = e.r.config().BGP
	if eff := bg.effective(bg.Neighbors[0]); eff.HoldTime != 0 || eff.RemoteAS != 65001 {
		t.Fatalf("after no timers: %+v", eff)
	}
	e.mustApply(t, "router bgp 65000", "no neighbor 10.0.0.2 inherit peer-policy P", "no template peer-policy P", "end")
	if run := e.r.runningIOS(); strings.Contains(run, "peer-policy") || !strings.Contains(run, "template peer-session S") {
		t.Errorf("running configuration:\n%s", run)
	}
}

func TestBGPTemplateShow(t *testing.T) {
	c, err := parseIOS(bgpTemplateIOS)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	printBGPTemplates(&cliCtx{out: &out}, redactedConfig(c).BGP, "session", []string{"IBGP"})
	s := out.String()
	for _, want := range []string{"Template: IBGP\n Inherits: BASE\n", " Locally configured session commands:\n  update-source 10.0.0.1\n  timers 5 15\n",
		" Inherited session commands:\n  remote-as 65000\n", "Used by: 10.0.0.2, 10.0.0.3"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "basepw") || strings.Contains(s, "timers 10 30") {
		t.Errorf("secret or overridden line shown:\n%s", s)
	}
	out.Reset()
	printBGPTemplates(&cliCtx{out: &out}, c.BGP, "policy", []string{"RR"})
	if s := out.String(); !strings.Contains(s, "Inherits: COMMON (seq 10), LOW (seq 5), HIGH (seq 20)") || !strings.Contains(s, "  weight 200\n") || strings.Contains(s, "weight 100") {
		t.Errorf("%s", s)
	}
	if red := redactIOS(renderIOS(c)); strings.Contains(red, "basepw") {
		t.Error("template password not redacted")
	}
}
