package main

import (
	"fmt"
	"strings"
	"testing"
)

const portSecIOS = `router-id 1.1.1.1
bridge 1 protocol ieee
vlan 10
interface eth1
 switchport mode access
 switchport access vlan 10
 switchport port-security maximum 2
 switchport port-security violation restrict
 switchport port-security mac-address 0200.0000.0001
 switchport port-security
interface eth2
 switchport mode access
 switchport port-security
interface eth3
 bridge-group 1
 switchport port-security violation protect
`

func TestPortSecurityConfig(t *testing.T) {
	c, err := parseIOS(portSecIOS)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.PortSecurity) != 3 {
		t.Fatalf("%+v", c.PortSecurity)
	}
	p := c.PortSecurity[0]
	if p.Interface != "eth1" || !p.Enabled || p.Maximum != 2 || p.Violation != "restrict" || len(p.MACs) != 1 || p.MACs[0] != "0200.0000.0001" {
		t.Errorf("eth1 %+v", p)
	}
	if q := c.PortSecurity[1]; q.max() != 1 || q.violation() != "shutdown" || !q.Enabled {
		t.Errorf("eth2 defaults %+v", q)
	}
	if q := c.PortSecurity[2]; q.Enabled {
		t.Errorf("eth3 is not enabled: %+v", q)
	}
	out := renderIOS(c)
	for _, l := range []string{" switchport port-security maximum 2", " switchport port-security violation restrict",
		" switchport port-security mac-address 0200.0000.0001", " switchport port-security violation protect"} {
		if !strings.Contains(out, l) {
			t.Errorf("render lacks %q\n%s", l, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	base := "router-id 1.1.1.1\ninterface eth1\n switchport mode access\n"
	for _, bad := range []string{
		"interface eth9\n switchport port-security\n", // not a switch port
		" switchport port-security maximum 1\n switchport port-security mac-address 0200.0000.0001\n switchport port-security mac-address 0200.0000.0002\n", // over the maximum
		" switchport port-security mac-address 0100.5e00.0001\n", // multicast
		" switchport port-security maximum 5000\n",
	} {
		if _, err := parseIOS(base + bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPortSecurityScript(t *testing.T) {
	c, _ := parseIOS(portSecIOS)
	ports := portSecEnabled(c)
	s := portSecScript(ports)
	for _, want := range []string{
		"table bridge bgprouter_portsec {",
		"set s0 { type ether_addr; size 2; flags dynamic; elements = { 02:00:00:00:00:01 }; }",
		"set s1 { type ether_addr; size 1; flags dynamic; }",
		`iifname "eth1" jump p0`, `iifname "eth2" jump p1`,
		"ether saddr @s0 accept\n    add @s0 { ether saddr } accept\n    update @x0 { ether saddr }\n    counter name \"v0\" drop",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q\n%s", want, s)
		}
	}
	if strings.Contains(s, "eth3") {
		t.Error("a port without switchport port-security is enforced")
	}
	if portSecScript(nil) != "" {
		t.Error("script without ports")
	}
	ports[1].Violation = "protect"
	if s := portSecScript(ports); strings.Contains(s, `counter name "v1"`) {
		t.Error("protect counts violations")
	}
}

func TestPortSecurityParseJSON(t *testing.T) {
	data := `{"nftables":[{"metainfo":{}},{"table":{"family":"bridge","name":"bgprouter_portsec"}},
{"set":{"family":"bridge","name":"s0","table":"bgprouter_portsec","type":"ether_addr","size":2,"flags":["dynamic"],"elem":["02:00:00:00:00:01","02:00:00:00:00:09"]}},
{"set":{"family":"bridge","name":"x0","table":"bgprouter_portsec","type":"ether_addr","elem":[{"elem":{"val":"02:00:00:00:00:66","timeout":600,"expires":590}}]}},
{"counter":{"family":"bridge","name":"v0","table":"bgprouter_portsec","packets":7,"bytes":700}}]}`
	st, err := parsePortSecJSON([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if s := st[0]; s == nil || len(s.learned) != 2 || s.learned[1] != "0200.0000.0009" || len(s.violators) != 1 || s.violators[0] != "0200.0000.0066" || s.violations != 7 {
		t.Fatalf("%+v", st[0])
	}
}

type fakePortSecBE struct {
	script  string
	removed int
	sets    map[string][]string
	links   map[string]bool // false: set down
	carr    map[string]bool
	viol    map[int]uint64
	bad     map[int][]string
}

func (f *fakePortSecBE) load(s string) error { f.script = s; return nil }
func (f *fakePortSecBE) remove() error       { f.removed++; f.script = ""; return nil }
func (f *fakePortSecBE) list() ([]byte, error) {
	var parts []string
	for i := 0; i < 4; i++ {
		var els []string
		for _, m := range f.sets[fmt.Sprintf("s%d", i)] {
			els = append(els, fmt.Sprintf("%q", m))
		}
		parts = append(parts, fmt.Sprintf(`{"set":{"name":"s%d","elem":[%s]}}`, i, strings.Join(els, ",")))
		var bad []string
		for _, m := range f.bad[i] {
			bad = append(bad, fmt.Sprintf("%q", m))
		}
		parts = append(parts, fmt.Sprintf(`{"set":{"name":"x%d","elem":[%s]}}`, i, strings.Join(bad, ",")),
			fmt.Sprintf(`{"counter":{"name":"v%d","packets":%d}}`, i, f.viol[i]))
	}
	return []byte(`{"nftables":[` + strings.Join(parts, ",") + `]}`), nil
}
func (f *fakePortSecBE) flush(set string, static []string) error {
	f.sets[set] = nil
	for _, m := range static {
		f.sets[set] = append(f.sets[set], strings.ReplaceAll(m, ".", ""))
	}
	return nil
}
func (f *fakePortSecBE) setLink(n string, up bool) error { f.links[n] = up; return nil }
func (f *fakePortSecBE) carrier(n string) bool           { return f.carr[n] }

func TestPortSecurityManager(t *testing.T) {
	c, _ := parseIOS(portSecIOS)
	be := &fakePortSecBE{sets: map[string][]string{}, links: map[string]bool{}, carr: map[string]bool{"eth1": true, "eth2": true},
		viol: map[int]uint64{}, bad: map[int][]string{}}
	s := newPortSec(be)
	if err := s.configure(c); err != nil || !strings.Contains(be.script, "jump p1") {
		t.Fatalf("configure: %v %q", err, be.script)
	}
	be.sets["s0"] = []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}
	be.sets["s1"] = []string{"02:00:00:00:00:03"}
	s.poll()
	// eth2 (shutdown) sees a second address: err-disabled
	be.viol[1], be.bad[1] = 3, []string{"02:00:00:00:00:04"}
	s.poll()
	if up, ok := be.links["eth2"]; !ok || up {
		t.Fatalf("eth2 not shut down: %v", be.links)
	}
	// its device is recreated, and comes back into the bridge with the link up
	be.links["eth2"] = true
	s.poll()
	if be.links["eth2"] {
		t.Fatal("a recreated device lifted the err-disable")
	}
	// eth1 (restrict) only counts
	be.viol[0], be.bad[0] = 5, []string{"02:00:00:00:00:05"}
	s.poll()
	if _, ok := be.links["eth1"]; ok {
		t.Error("restrict changed the link")
	}
	st := s.status()
	if len(st) != 3 || st[0].Violations != 5 || st[0].LastSource != "0200.0000.0005" || len(st[0].Addresses) != 2 ||
		st[1].Status != "secure-shutdown" || st[1].Violations != 3 || st[0].Status != "secure-up" || st[2].Status != "disabled" {
		t.Fatalf("status %+v", st)
	}
	// eth1 loses its link: the learned address goes, the configured one stays
	be.carr["eth1"] = false
	s.poll()
	if got := be.sets["s0"]; len(got) != 1 || got[0] != "020000000001" {
		t.Errorf("after link loss %v", got)
	}
	if err := s.clear("eth2"); err != nil || !be.links["eth2"] || len(be.sets["s1"]) != 0 {
		t.Fatalf("clear: %v %v %v", err, be.links, be.sets)
	}
	if st := s.status(); st[1].Status != "secure-up" || st[1].Violations != 0 {
		t.Errorf("after clear %+v", st[1])
	}
	if err := s.clear("eth3"); err == nil {
		t.Error("clear on a port without port security")
	}
	// err-disable again, then remove the configuration: the port comes back
	be.viol[1] = 4
	s.poll()
	if be.links["eth2"] {
		t.Fatal("not shut down again")
	}
	c.PortSecurity = nil
	if err := s.configure(c); err != nil || be.removed != 1 || !be.links["eth2"] {
		t.Fatalf("removal: %v removed=%d links=%v", err, be.removed, be.links)
	}
}
