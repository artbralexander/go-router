package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVPCParams(t *testing.T) {
	base := strings.Replace(vpcTestConfig, "vlan 20\n", "vlan 20\n!\nspanning-tree mode mst\n!\nspanning-tree mst configuration\n name region\n revision 3\n instance 1 vlan 10\n", 1)
	params := func(text string) []vpcParam {
		t.Helper()
		p, idle := planVPC(mustIOS(t, text))
		if idle != "" {
			t.Fatal(idle)
		}
		if err := checkVPCParams(p.Check); err != nil {
			t.Fatal(err)
		}
		return p.Check
	}
	own := params(base)
	for _, x := range compareVPC(own, params(base)) {
		if !x.OK {
			t.Errorf("the same configuration differs: %+v", x)
		}
	}
	seen := map[string]int{}
	for _, p := range own {
		k := fmt.Sprint(p.VPC, p.Name)
		if seen[k]++; seen[k] > 1 {
			t.Errorf("%s is there twice", k)
		}
	}
	po1 := "interface po1\n switchport mode trunk\n"
	for _, x := range []struct {
		old, new, name string
		vpc, typ       int
	}{
		{"mode mst\n", "mode rstp\n", vpcParamSTP, 0, 1},
		{"name region", "name other", "MST region name", 0, 1},
		{"revision 3", "revision 4", "MST region revision", 0, 1},
		{"instance 1 vlan 10", "instance 1 vlan 20", "MST instances", 0, 1},
		{po1, po1 + " switchport trunk native vlan 10\n", "native VLAN", 1, 1},
		{po1, po1 + " switchport trunk allowed vlan 10\n", "allowed VLANs", 1, 2},
		{po1, "interface po1\n switchport access vlan 10\n", "port mode", 1, 1},
		{po1, po1 + " mtu 9000\n", "MTU", 1, 1},
		{po1, po1 + " spanning-tree guard root\n", "spanning-tree guard", 1, 1},
		{po1, po1 + " spanning-tree bpduguard enable\n", "bpduguard", 1, 1},
		{"vpc domain 7\n", "vpc domain 7\n system-priority 9\n", "system-priority", 0, 2},
		{"vpc domain 7\n", "vpc domain 7\n peer-switch\n", vpcParamSwitch, 0, 2},
		{"vlan 20\n", "vlan 20\n!\nvlan 30\n", "VLANs", 0, 2},
		{"interface vlan20\n ip", "interface vlan20\n shutdown\n ip", "VLAN interfaces", 0, 2},
	} {
		text := strings.Replace(base, x.old, x.new, 1)
		if text == base {
			t.Fatalf("%q is not in the configuration", x.old)
		}
		if !slices.ContainsFunc(compareVPC(own, params(text)), func(p VPCParam) bool {
			return !p.OK && p.Name == x.name && p.VPC == x.vpc && p.Type == x.typ
		}) {
			t.Errorf("%q: no difference in %s: %+v", x.new, x.name, compareVPC(own, params(text)))
		}
	}
	// a vPC of one router only is no difference
	other := strings.Replace(base, " vpc 1\n", " vpc 2\n", 1)
	for _, x := range compareVPC(own, params(other)) {
		if x.VPC != 0 || !x.OK {
			t.Errorf("another vpc number: %+v", x)
		}
	}
	p, _ := planVPC(mustIOS(t, strings.Replace(base, "interface po10\n switchport mode trunk\n", "interface po10\n switchport mode trunk\n switchport trunk allowed vlan 20-4094\n", 1)))
	if len(p.Missing) != 1 || !strings.Contains(p.Missing[0], "VLANs 1-19 of vpc 1") {
		t.Errorf("missing on the peer link: %q", p.Missing)
	}
}

// Of settings that differ the secondary draws the consequence, and never both routers
// unless they are told to.
func TestVPCConsistency(t *testing.T) {
	t.Parallel()
	w := vsUp(t, 11)
	set := (*vsRouter).set
	again := func(r *vsRouter) { r.c.configure(r.plan(), w.now) }
	if w.a.c.role != vpcRolePrimary {
		t.Fatal("A is not primary")
	}
	uses := func(a1, a2, b1, b2 bool) func() bool {
		return func() bool {
			return w.a.uses(1) == a1 && w.a.uses(2) == a2 && w.b.uses(1) == b1 && w.b.uses(2) == b2
		}
	}
	set(w.a, 1, "new")
	w.until(2*time.Second, "B leaves vpc 1", uses(true, true, false, true))
	w.legs["A1"] = false
	w.until(10*time.Second, "B takes vpc 1, better than none", uses(false, true, true, true))
	w.legs["A1"] = true
	w.until(15*time.Second, "A has vpc 1 again", uses(true, true, false, true))
	set(w.b, 1, "new")
	w.until(15*time.Second, "alike again", uses(true, true, true, true))
	set(w.b, 0, "new")
	w.until(2*time.Second, "B leaves all", uses(true, true, false, false))
	w.b.kill() // the daemon starts again and still knows
	w.run(3 * time.Second)
	w.b.start()
	w.run(30 * time.Second)
	if !uses(true, true, false, false)() {
		t.Fatal(w.dump())
	}
	w.b.kill()
	w.b.on = false
	w.run(time.Minute)
	w.b.boot()
	w.a.kill() // the one that is left carries on, whatever differs
	w.a.on = false
	w.until(3*time.Minute, "B alone", func() bool { return w.b.uses(1) && w.b.uses(2) })
	w.a.boot()
	w.until(time.Minute, "one of them", func() bool { return w.a.c.synced && w.b.c.synced && w.b.uses(1) != w.a.uses(1) })
	w.a.strict = true
	again(w.a)
	w.until(5*time.Second, "both close them", uses(false, false, false, false))
	set(w.b, 0, "")
	w.until(time.Minute, "all is well", func() bool { return w.settled() == "" })
	w.ok()
}
