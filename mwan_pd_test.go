package main

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Two uplinks, each with its own DHCPv6-PD client; the LAN takes subnet 1 of both.
const mwanPDConfig = `router-id 192.0.2.1
interface eth1
 ip address dhcp
 ipv6 address autoconfig
 ipv6 dhcp client pd hint ::/56
 ip nat outside
!
interface eth2
 ip address dhcp
 ipv6 address autoconfig
 ipv6 dhcp client pd
 ip nat outside
!
interface eth4
 ip address 10.1.0.1 255.255.255.0
 ipv6 address dhcp-pd subnet-id 1
!
wan uplink ISP1
 interface eth1
 ip next-hop dhcp
 ipv6 next-hop autoconfig
!
wan uplink ISP2
 interface eth2
 ip next-hop dhcp
 ipv6 next-hop autoconfig
!
`

func TestMWANPDConfig(t *testing.T) {
	c, err := parseIOS(mwanPDConfig)
	if err != nil {
		t.Fatal(err)
	}
	if c.WAN.Interface != "eth1" || len(c.WANExtra) != 1 || !c.WANExtra[0].DHCPv6PD || c.WAN.PDLength != 56 {
		t.Fatalf("clients %+v %+v", c.WAN, c.WANExtra)
	}
	want := []PDLANConf{{Interface: "eth4", SubnetID: 1}}
	if !slices.Equal(c.WAN.PDLAN, want) || !slices.Equal(c.WANExtra[0].PDLAN, want) {
		t.Fatalf("lan %+v %+v", c.WAN.PDLAN, c.WANExtra[0].PDLAN)
	}
	text := renderIOS(c)
	if strings.Count(text, "ipv6 dhcp client pd") != 2 || strings.Count(text, "dhcp-pd subnet-id 1") != 1 {
		t.Fatalf("render:\n%s", text)
	}
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(c2) != text {
		t.Fatalf("round trip:\n%s\n---\n%s", text, renderIOS(c2))
	}
	// whatever order the interfaces come in, the first PD client is the lowest
	swapped := strings.Replace(mwanPDConfig, "interface eth1\n ip address dhcp\n ipv6 address autoconfig\n ipv6 dhcp client pd hint ::/56\n", "interface eth1\n ip address dhcp\n ipv6 address autoconfig\n", 1)
	c3, err := parseIOS(swapped)
	if err != nil {
		t.Fatal(err)
	}
	if c3.WAN.Interface != "eth2" || c3.WANExtra[0].DHCPv6PD || len(c3.WANExtra[0].PDLAN) != 0 || !slices.Equal(c3.WAN.PDLAN, want) {
		t.Fatalf("PD on eth2 only: %+v %+v", c3.WAN, c3.WANExtra[0])
	}
	// PD on a further client needs it on the first one, here the one with the distance
	static := strings.Replace(mwanPDConfig, "interface eth2\n ip address dhcp\n ipv6 address autoconfig\n ipv6 dhcp client pd\n",
		"interface eth2\n ip address dhcp\n ip dhcp client default-router distance 7\n ipv6 address autoconfig\n", 1)
	if _, err := parseIOS(static); err == nil || !strings.Contains(err.Error(), "needs it on the first") {
		t.Fatalf("static first without PD: %v", err)
	}
	// JSON: a further client's LAN subnets are the first one's
	c.WANExtra[0].PDLAN = []PDLANConf{{Interface: "eth4", SubnetID: 2}}
	c.WAN.PDLAN = nil
	if err := normalizeWANClients(c); err != nil || !slices.Equal(c.WANExtra[0].PDLAN, c.WAN.PDLAN) {
		t.Fatalf("normalize: %v %+v %+v", err, c.WAN.PDLAN, c.WANExtra[0].PDLAN)
	}
	// LAN subnets with no prefix delegation anywhere
	c.WAN.DHCPv6PD, c.WANExtra[0].DHCPv6PD = false, false
	if err := validateMWAN(c); err == nil {
		t.Fatal("LAN subnets without prefix delegation accepted")
	}
}

func TestMWANPDRules(t *testing.T) {
	ups := mwanTestUps()
	ups[1].PD6 = netip.MustParsePrefix("2001:db8:2::/56")
	rs := mwanRules(ups, 254)
	want := []mwanRule{
		{V6: true, Prio: 602, From: ups[1].PD6, Table: 254, Suppress: true},
		{V6: true, Prio: 612, From: ups[1].PD6, Table: 1000302},
	}
	for _, w := range want {
		if !slices.Contains(rs, w) {
			t.Errorf("missing %+v in %+v", w, rs)
		}
	}
	if a := strings.Join(want[1].args(), " "); a != "priority 612 from 2001:db8:2::/56 lookup 1000302" {
		t.Errorf("args %q", a)
	}
	if a := strings.Join(rs[0].args(), " "); a != "priority 601 from 192.0.2.2 lookup 254 suppress_prefixlength 0" {
		t.Errorf("args %q", a)
	}
	// read back from the kernel
	js := `[{"priority":602,"src":"2001:db8:2::","srclen":56,"table":"main","suppress_prefixlen":0},
{"priority":612,"src":"2001:db8:2::","srclen":56,"table":"1000302"}]`
	got, err := parseMWANRules(js, true)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestMWANPDDeprecation(t *testing.T) {
	c, err := parseIOS(mwanPDConfig)
	if err != nil {
		t.Fatal(err)
	}
	be := &fakeMWAN{routes: map[mwanRouteKey]mwanRouteVal{}, links: map[string]bool{"eth1": true, "eth2": true}}
	m := newMWANManager(be)
	m.dhcpGW = func(iface string) netip.Addr { return ip("192.0.2.1") }
	pds := map[string]netip.Prefix{"eth1": netip.MustParsePrefix("2001:db8:1::/56"), "eth2": netip.MustParsePrefix("2001:db8:2::/56")}
	var mu sync.Mutex
	var calls []map[string]bool
	m.pdPrefix = func(iface string) netip.Prefix { return pds[iface] }
	m.onPDDown = func(d map[string]bool) { mu.Lock(); calls = append(calls, d); mu.Unlock() }
	if err := m.configure(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	defer m.stop()
	m.evaluate()
	rules, _ := be.Rules()
	if !slices.Contains(rules, mwanRule{V6: true, Prio: 611, From: pds["eth1"], Table: 1000301}) ||
		!slices.Contains(rules, mwanRule{V6: true, Prio: 612, From: pds["eth2"], Table: 1000302}) {
		t.Fatalf("rules %+v", rules)
	}
	mu.Lock()
	if len(calls) != 0 {
		t.Fatalf("deprecation while healthy: %v", calls)
	}
	mu.Unlock()
	// ISP2's link goes down: its prefix is deprecated
	be.mu.Lock()
	be.links["eth2"] = false
	be.mu.Unlock()
	m.evaluate()
	m.evaluate()
	mu.Lock()
	if len(calls) != 1 || !calls[0]["eth2"] || calls[0]["eth1"] {
		t.Fatalf("down: %v", calls)
	}
	mu.Unlock()
	if st := m.status(); st.Uplinks[1].Prefix6 != "2001:db8:2::/56" || !st.Uplinks[1].Deprecated || st.Uplinks[0].Deprecated {
		t.Fatalf("status %+v", st.Uplinks)
	}
	// back: preferred again
	be.mu.Lock()
	be.links["eth2"] = true
	be.mu.Unlock()
	m.evaluate()
	mu.Lock()
	if len(calls) != 2 || len(calls[1]) != 0 {
		t.Fatalf("up: %v", calls)
	}
	mu.Unlock()
}

func TestMWANPDDelivery(t *testing.T) {
	if v, p := pdLifetimes(24*time.Hour, 12*time.Hour, true); v != 2*time.Hour || p != 0 {
		t.Fatalf("deprecated %v %v", v, p)
	}
	if v, p := pdLifetimes(time.Hour, 30*time.Minute, true); v != time.Hour || p != 0 {
		t.Fatalf("deprecated short %v %v", v, p)
	}
	if v, p := pdLifetimes(time.Hour, 30*time.Minute, false); v != time.Hour || p != 30*time.Minute {
		t.Fatalf("healthy %v %v", v, p)
	}
	lan := &raIface{name: "eth4"}
	r := &Router{st: newUnitState(), ra: &RADaemon{log: slog.Default(), now: time.Now, ifaces: []*raIface{lan}}}
	p1, p2 := netip.MustParsePrefix("2001:db8:1:1::/64"), netip.MustParsePrefix("2001:db8:2:1::/64")
	r.delegatedFrom("eth1", true)("eth4", p1, 24*time.Hour, 12*time.Hour)
	r.delegatedFrom("eth2", false)("eth4", p2, 24*time.Hour, 12*time.Hour)
	pref := func(p netip.Prefix) time.Duration {
		lan.mu.Lock()
		defer lan.mu.Unlock()
		return time.Until(lan.dynamic[p].pref)
	}
	if pref(p1) < time.Hour || pref(p2) < time.Hour || len(r.st.pd) != 2 {
		t.Fatalf("both preferred: %v %v %d", pref(p1), pref(p2), len(r.st.pd))
	}
	r.setPDDown(map[string]bool{"eth2": true})
	if pref(p1) < time.Hour || pref(p2) > 0 || time.Until(lan.dynamic[p2].valid) > 2*time.Hour {
		t.Fatalf("eth2 deprecated: %v %v", pref(p1), pref(p2))
	}
	r.setPDDown(nil)
	if pref(p2) < time.Hour {
		t.Fatalf("eth2 preferred again: %v", pref(p2))
	}
	r.forgetPD("eth2")
	if len(r.st.pd) != 1 {
		t.Fatalf("forget: %d", len(r.st.pd))
	}
	r.delegatedFrom("eth1", true)("eth4", p1, 0, 0)
	if len(r.st.pd) != 0 || !lan.dynamic[p1].valid.IsZero() {
		t.Fatal("withdrawal")
	}
}
