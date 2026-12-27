package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// consistencyCorpus is every configuration the tests have at hand that parses on its own:
// the lab configurations and the full examples of each area's tests. Each one exercises
// a different part of the grammar.
func consistencyCorpus(t *testing.T) map[string]*Config {
	t.Helper()
	out := map[string]*Config{}
	files, _ := filepath.Glob("lab/*.cfg")
	more, _ := filepath.Glob("lab/*/*.cfg")
	for _, f := range append(files, more...) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if cfg, err := configFromBytes(b); err == nil {
			out[f] = cfg
		}
	}
	for name, text := range map[string]string{
		"zbfIOS": zbfIOS, "guestDocIOS": guestDocIOS, "qosText": "router-id 1.1.1.1\n" + qosText, "vrrpBase": vrrpBase,
		"mwan": mwanBase + mwanUplinks, "systemTestConfig": systemTestConfig, "dhcpIOSText": dhcpIOSText,
		"dnsFullIOS": dnsFullIOS, "natForwards": "router-id 1.1.1.1\n" + natForwards, "pbrIOS": pbrIOS, "trackIOS": trackIOS,
		"tunnelModesIOS": tunnelModesIOS, "ifaceIOS": ifaceIOS, "ogIOS": ogIOS,
		"addrListIOS":  addrListIOS,                              // address lists from URLs (addrlist_test.go)
		"dnsBlockIOS":  dnsBlockIOS,                              // DNS blocklists (dns_block_test.go)
		"waveBIOS":     waveBIOS,                                 // tunnels area, wave B
		"eemIOS":       eemIOS,                                   // event manager (eem_test.go)
		"ipsec":        ipsecTestConfig,                          // IPsec (ipsec_config_test.go)
		"igpVRFText":   igpVRFText,                               // IGP instances in VRFs (igp_vrf_test.go)
		"guardAll":     guardL2Text + guardAllText,               // LAN guard (languard_test.go)
		"callHomeIOS":  callHomeIOS,                              // alerts (callhome_test.go)
		"historyIOS":   historyIOS,                               // history graphs (history_test.go)
		"bgpExtrasIOS": bgpExtrasIOS,                             // BGP options per address family (bgp_extras_test.go)
		"dot1xIOS":     "router-id 192.0.2.254\n" + dot1xIOSText, // port access control (dot1x_config_test.go)
		"vpnUsers":     vpnUserConfig,                            // attributes and accounting of VPN users (vpn_user_test.go)
		"pppAAA":       "router-id 192.0.2.1\n" + pppAAAText,     // method lists for PPP users (ppp_aaa_test.go)
		"nbar":         "router-id 192.0.2.1\n" + nbarText,       // application recognition (nbar_test.go)
		"subscribers":  "router-id 192.0.2.1\n" + subTestText,    // subscriber sessions (subscriber_test.go)
	} {
		if cfg, err := parseIOS(text); err == nil {
			out[name] = cfg
		} else {
			t.Logf("%s does not parse alone: %v", name, err)
		}
	}
	return out
}

// blockLines returns the texts of the lines in the block reached through path.
func blockLines(tree []*cfgLine, path []string) []string {
	for _, p := range path {
		var next []*cfgLine
		for _, l := range tree {
			if l.text == p {
				next = l.children
				break
			}
		}
		tree = next
	}
	var out []string
	for _, l := range tree {
		out = append(out, l.text)
	}
	return out
}

// Every line the router writes has a "no" form: typed in its mode, "no LINE" removes it, and
// once the result is applied the line does not come back (a rendered default that cannot be
// removed, or a no form that removes the wrong thing, fails here).
func TestEveryConfigLineHasNoForm(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.r.inventory = func() ([]ifaceView, error) { return nil, nil }
	checked := 0
	for name, cfg := range consistencyCorpus(t) {
		text := renderIOS(cfg)
		var walk func(lines []*cfgLine, path, modes []string)
		walk = func(lines []*cfgLine, path, modes []string) {
			for _, l := range lines {
				if strings.HasPrefix(l.text, "no ") || l.text == "end" {
					continue
				}
				n, _, _, err := parseCanon(iosGrammar()[modes[len(modes)-1]], l.text, false)
				if err != nil {
					continue // TestModeScopeAcceptsRenderedConfigs reports these
				}
				// a fresh session positioned in the line's block
				out := &strings.Builder{}
				e.c.out = out
				s := &cfgSession{c: e.c, exec: cliTree(), tree: parseCfgTree(text), modes: append([]string(nil), modes...)}
				list := s.tree
				for _, p := range path {
					for _, pl := range list {
						if pl.text == p {
							s.stack = append(s.stack, pl)
							list = pl.children
							break
						}
					}
				}
				s.negate(l.text)
				checked++
				if strings.Contains(out.String(), "% Multicast routing stays on while") {
					continue // "ip pim" turns it on by itself: refused until those lines are gone
				}
				if msg := out.String(); strings.Contains(msg, "%") && !strings.Contains(msg, "due to disabling VRF") {
					t.Errorf("%s: no %s (in %q): %s", name, l.text, path, out.String())
					continue
				}
				after := renderCfgTree(s.tree)
				if slicesContains(blockLines(parseCfgTree(after), path), l.text) {
					t.Errorf("%s: no %s (in %q) left the line in place", name, l.text, path)
					continue
				}
				// removing it may leave a reference dangling (an access list still applied):
				// validation says so, which is right; otherwise the line must stay gone
				if c2, err := parseIOS(after); err == nil && !impliedByOthers(text, path, l.text) {
					if slicesContains(blockLines(parseCfgTree(renderIOS(c2)), path), l.text) {
						t.Errorf("%s: no %s (in %q) comes back after the change is applied", name, l.text, path)
					}
				}
				if n.mode != "" && len(l.children) > 0 {
					walk(l.children, append(append([]string(nil), path...), l.text), append(append([]string(nil), modes...), n.mode))
				}
			}
		}
		walk(parseCfgTree(text), nil, []string{modeGlobal})
	}
	if checked < 200 {
		t.Fatalf("only %d lines checked", checked)
	}
	t.Logf("%d lines negated", checked)
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// impliedByOthers lists the lines whose removal is undone by other lines of the same
// configuration, on purpose or as a known gap of another area:
//   - "switchport mode": the access and trunk settings imply their mode, as there is no
//     dynamic mode (layer 2 design, docs/layer2.md).
//   - OSPF: "passive-interface X" names an interface to advertise, so "no interface X"
//     comes back with it (docs/configuration.md, OSPF).
//   - BGP: with "bgp default ipv4-unicast" (the default, as on IOS) every neighbor is
//     active in IPv4 unicast unless deactivated, so "address-family ipv4 unicast" is
//     written again for them (bgp_af.go).
func impliedByOthers(text string, path []string, line string) bool {
	in := func(prefix string) bool { return len(path) > 0 && strings.HasPrefix(path[0], prefix) }
	switch {
	case in("interface ") && strings.HasPrefix(line, "switchport mode "):
		return true
	case in("interface ") && line == "tunnel mode gre ip": // the default mode, rendered for every GRE tunnel
		return true
	case len(path) == 0 && strings.HasPrefix(line, "interface ") && strings.Contains(text, " passive-interface "+strings.TrimPrefix(line, "interface ")+"\n"):
		return true
	case in("router bgp ") && len(path) == 1 && line == "address-family ipv4 unicast" && !strings.Contains(text, "\n no bgp default ipv4-unicast\n"):
		return true
	case in("router bgp ") && len(path) == 1 && strings.HasPrefix(line, "address-family ipv4 vrf ") &&
		strings.Contains(text, "address-family ipv6 vrf "+strings.TrimPrefix(line, "address-family ipv4 vrf ")+"\n"):
		return true // the VRF's BGP is still there, with its redistribution
	}
	return false
}

// "no" with free text, and the lines a "no" takes with it.
func TestCLINegateFreeTextAndCascades(t *testing.T) {
	e := newE2ERig(t, `router-id 1.1.1.1
lldp run
lldp timer 10
interface eth0
 description uplink to the core
 ip address 10.0.0.1 255.255.255.0
 ip ospf 1 area 0
 ip ospf cost 20
!
router ospf 1
!
end
`)
	e.mustApply(t, "interface eth0", "no description uplink to the core", "end")
	if got := e.r.runningIOS(); strings.Contains(got, "description") {
		t.Errorf("no description with several words left it:\n%s", got)
	}
	e.mustApply(t, "no router ospf 1", "no lldp run", "end")
	got := e.r.runningIOS()
	for _, gone := range []string{"router ospf", "ip ospf", "lldp"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q still configured:\n%s", gone, got)
		}
	}
	if e.r.config().OSPF != nil {
		t.Errorf("OSPF still configured: %+v", e.r.config().OSPF)
	}
}

// Every node of the exec and configuration grammars has help text for "?", and keywords
// are lower case (IOS spells a few in capitals, which are listed).
func TestGrammarHelpAndKeywords(t *testing.T) {
	upper := map[string]bool{"Null0": true, "DDNS": true, "HTTP": true, "engineID": true,
		"overThreshold": true, "xOfy": true, "trapOnly": true, "triggerOnly": true, "trapAndTrigger": true,
		"DMM": true, "SLM": true, "IPv4-interface": true, "IPv6-interface": true}
	for el := range slaElements { // ip sla reaction-configuration ... react jitterAvg
		upper[el] = true
	}
	seen := map[*cliNode]bool{}
	var walk func(n *cliNode, path, tree string)
	walk = func(n *cliNode, path, tree string) {
		if seen[n] {
			return
		}
		seen[n] = true
		words := map[string]bool{}
		for _, c := range n.children {
			p := strings.TrimSpace(path + " " + c.word)
			if strings.TrimSpace(c.help) == "" {
				t.Errorf("%s: %q has no help", tree, p)
			}
			if !c.param && c.word != strings.ToLower(c.word) && !upper[c.word] {
				t.Errorf("%s: keyword %q is not lower case", tree, p)
			}
			if words[c.word] {
				t.Errorf("%s: %q is offered twice", tree, p)
			}
			words[c.word] = true
			walk(c, p, tree)
		}
	}
	walk(cliTree(), "", "exec")
	for m, r := range iosGrammar() {
		walk(r, "", m)
	}
}

// The abbreviations IOS users type out of habit must stay unique when new commands are
// added (a new top-level "sh..." word would break "sh run").
func TestCommonAbbreviationsResolve(t *testing.T) {
	exec := []string{"sh run", "sh ru", "sh run int eth0", "sh ip ro", "sh ip int br", "sh ip b su", "sh int", "sh int st",
		"sh int desc", "conf t", "wr", "wr mem", "sh ver", "sh log", "sh clo", "sh arp", "sh vrf", "sh ip vrf", "sh bgp su",
		"sh ip ospf nei", "sh ipv6 ro", "sh ip nat tr", "sh access-l", "sh ip dhcp bind", "sh vrrp", "sh ntp ass",
		"sh proc", "sh tech", "sh start", "sh ip route vrf red", "ping 1.1.1.1", "trace 1.1.1.1", "sh mac add",
		"sh lldp nei", "sh vlan br", "sh ip pro", "sh policy-map", "sh class-map", "sh zone sec", "sh track",
		"sh ip sla sum", "sh priv", "sh firewall", "sh wan", "sh ip cef", "sh hosts", "sh etherc su", "cop run start",
		"term len 0", "ex"}
	for _, l := range exec {
		if _, _, _, err := parseCanon(cliTree(), l, true); err != nil {
			t.Errorf("exec %q: %v", l, err)
		}
	}
	cfg := []string{"int eth0", "router bgp 1", "host r1", "ip dhcp pool P", "ip access-list ext A", "access-list 1 permit any",
		"route-map RM permit 10", "ip prefix-list P seq 5 permit 0.0.0.0/0", "ntp server 1.1.1.1", "logging host 1.1.1.1",
		"username u secret x", "line vty 0 4", "router ospf 1", "vrf def red", "ip name-server 1.1.1.1", "ip domain name x",
		"banner motd #x#", "ip routing", "ipv6 unicast-routing", "class-map C", "policy-map P", "zone security Z",
		"object-group network N", "track 1 ip sla 1", "ip sla 1", "router isis", "interface Loopback0", "vlan 10",
		"ip route vrf red 0.0.0.0/0 1.1.1.1", "ipv6 route ::/0 2001:db8::1"}
	for _, l := range cfg {
		if _, _, _, err := parseCanon(iosGrammar()[modeGlobal], l, true); err != nil {
			t.Errorf("config %q: %v", l, err)
		}
	}
}

func TestCLIShowPrivilegeAndIPVRF(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\nend\n")
	e.out.Reset()
	e.c.exec(cliTree(), "sh priv")
	wantLines(t, e.out.String(), "Current privilege level is 15")
	_, c, out := newFakeRouter(t)
	if got, want := cliRun(t, c, out, "show ip vrf"), cliRun(t, c, out, "show vrf"); got != want {
		t.Errorf("show ip vrf:\n%s\nshow vrf:\n%s", got, want)
	}
}

// A GET never changes the router: read-only logins (privilege below 15) may send any GET,
// and the X-Requested-With guard only covers other methods. So every endpoint that
// clears, saves or rolls back must refuse a GET.
func TestAPIActionsRefuseGET(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	var paths []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`HandleFunc\("(?:[A-Z]+ )?(/api/[^"{]*)"`).FindAllStringSubmatch(string(b), -1) {
			if regexp.MustCompile(`clear|/save$|/rollback$|/replace$|/confirm$|/revert$|/erase$`).MatchString(m[1]) {
				paths = append(paths, m[1])
			}
		}
	}
	if len(paths) < 10 {
		t.Fatalf("only %d action endpoints found: %v", len(paths), paths)
	}
	e := newE2ERig(t, "router-id 1.1.1.1\nend\n")
	h := e.r.webHandler(nil)
	for _, p := range paths {
		func() {
			defer func() {
				if v := recover(); v != nil {
					t.Errorf("GET %s ran the action (panicked: %v)", p, v)
				}
			}()
			req := httptest.NewRequest(http.MethodGet, p, nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code < 400 {
				t.Errorf("GET %s answered %d: %s", p, w.Code, w.Body.String())
			}
		}()
	}
}
