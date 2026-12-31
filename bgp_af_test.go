package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// afFams returns the families neighbor addr is active in.
func afFams(t *testing.T, c *Config, addr string) []string {
	t.Helper()
	for _, n := range c.BGP.Neighbors {
		if n.Address == addr {
			return c.BGP.effective(n).Families
		}
	}
	t.Fatalf("no neighbor %s", addr)
	return nil
}

// afParse parses text and checks that it renders to a configuration that means the same.
func afParse(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	again, err := parseIOS(renderIOS(c))
	if err != nil {
		t.Fatalf("%v\n%s", err, renderIOS(c))
	}
	if !jsonEqual(canonicalConfig(c), canonicalConfig(again)) || renderIOS(again) != renderIOS(c) {
		t.Fatalf("does not round trip:\n%s\n---\n%s", renderIOS(c), renderIOS(again))
	}
	return c
}

func wantFams(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: families %v, want %v", what, got, want)
	}
}

const afHead = "router-id 1.1.1.1\nrouter bgp 65000\n bgp default ipv4-unicast\n"

func TestBGPAFDefaultIPv4Unicast(t *testing.T) {
	c := afParse(t, afHead+` neighbor 10.0.0.2 remote-as 65002
 neighbor 2001:db8::2 remote-as 65003
 neighbor 10.0.0.3 remote-as 65004
 address-family ipv4 unicast
  no neighbor 10.0.0.3 activate
 exit-address-family
 address-family ipv6 unicast
  neighbor 2001:db8::2 activate
 exit-address-family
`)
	wantFams(t, "IPv4 neighbor", afFams(t, c, "10.0.0.2"), "ipv4")
	wantFams(t, "IPv6 neighbor", afFams(t, c, "2001:db8::2"), "ipv4", "ipv6")
	wantFams(t, "deactivated", afFams(t, c, "10.0.0.3"))
	text := renderIOS(c)
	for _, l := range []string{" bgp default ipv4-unicast\n", "  neighbor 10.0.0.2 activate\n", "  no neighbor 10.0.0.3 activate\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("missing %q:\n%s", l, text)
		}
	}

	// an IPv6 neighbor out of IPv4 unicast, and a VPN-only session without the default
	c = afParse(t, "router-id 1.1.1.1\nrouter bgp 65000\n no bgp default ipv4-unicast\n neighbor 2001:db8::2 remote-as 65003\n neighbor 10.0.0.9 remote-as 65000\n"+
		" neighbor 10.0.0.4 remote-as 65004\n address-family ipv4 unicast\n  no neighbor 10.0.0.4 activate\n"+
		" address-family ipv6 unicast\n  neighbor 2001:db8::2 activate\n address-family vpnv4 unicast\n  neighbor 10.0.0.9 activate\n")
	wantFams(t, "IPv6 only", afFams(t, c, "2001:db8::2"), "ipv6")
	wantFams(t, "VPN only", afFams(t, c, "10.0.0.9"), "ipv4-vpn")
	wantFams(t, "no family", afFams(t, c, "10.0.0.4"))
	if text := renderIOS(c); strings.Contains(text, "no neighbor 10.0.0.4 activate") {
		t.Errorf("a deactivation without effect is written:\n%s", text)
	}
}

func TestBGPAFEveryFamily(t *testing.T) {
	for _, af := range []struct{ mode, fam string }{
		{"ipv4 unicast", "ipv4"}, {"ipv6 unicast", "ipv6"}, {"ipv4 multicast", "ipv4-multicast"}, {"ipv6 multicast", "ipv6-multicast"},
		{"vpnv4 unicast", "ipv4-vpn"}, {"vpnv6 unicast", "ipv6-vpn"}, {"rtfilter unicast", "rtfilter"},
		{"ipv4 flowspec", "ipv4-flowspec"}, {"ipv6 flowspec", "ipv6-flowspec"}, {"l2vpn evpn", "evpn"}, {"l2vpn vpls", "vpls"}, {"link-state link-state", "link-state"},
		{"ipv4 mvpn", "ipv4-mvpn"}, {"ipv6 mvpn", "ipv6-mvpn"},
	} {
		c := afParse(t, "router-id 1.1.1.1\nrouter bgp 65000\n no bgp default ipv4-unicast\n neighbor 10.0.0.2 remote-as 65000\n address-family "+af.mode+"\n  neighbor 10.0.0.2 activate\n")
		wantFams(t, af.mode, afFams(t, c, "10.0.0.2"), af.fam)
		p, err := (&BGP{cfg: c.BGP}).buildPeer(c.BGP.effective(c.BGP.Neighbors[0]))
		if err != nil || len(p.families) != 1 || afConfName[p.families[0]] != af.fam || p.noFamily {
			t.Errorf("%s: peer families %v %v", af.mode, p.families, err)
		}
		// deactivated again: a deactivation of a family not on by default is not kept
		c = afParse(t, afHead+" neighbor 10.0.0.2 remote-as 65000\n address-family "+af.mode+"\n  neighbor 10.0.0.2 activate\n  no neighbor 10.0.0.2 activate\n")
		wantFams(t, af.mode+" deactivated", afFams(t, c, "10.0.0.2"), slices.DeleteFunc([]string{"ipv4"}, func(f string) bool { return f == af.fam })...)
	}
	// labeled unicast is IPv4/IPv6 unicast with send-label: the OPEN carries SAFI 4
	c := afParse(t, afHead+" neighbor 10.0.0.2 remote-as 65000\n address-family ipv6 unicast\n  neighbor 10.0.0.2 send-label\n")
	p, err := (&BGP{cfg: c.BGP}).buildPeer(c.BGP.effective(c.BGP.Neighbors[0]))
	if err != nil || !slices.Contains(p.families, famLU6) || !slices.Contains(p.families, famIPv4) {
		t.Errorf("labeled unicast: %v %v", p.families, err)
	}
}

func TestBGPAFNoFamilyStaysIdle(t *testing.T) {
	c := afParse(t, afHead+" neighbor 10.0.0.2 remote-as 65002\n address-family ipv4 unicast\n  no neighbor 10.0.0.2 activate\n")
	b, err := newBGP(c.BGP, ip("1.1.1.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := b.peers[ip("10.0.0.2")]
	if !p.noFamily || !p.quiet() {
		t.Fatal("a neighbor in no address family must not connect")
	}
	if st := b.NeighborStatus(); st[0].State != "Idle" || !strings.Contains(st[0].LastError, "address family") {
		t.Errorf("status %+v", st[0])
	}
}

func TestBGPAFPeerGroups(t *testing.T) {
	c := afParse(t, afHead+` neighbor CORE peer-group
 neighbor CORE remote-as 65000
 neighbor 10.0.0.2 peer-group CORE
 neighbor 10.0.0.3 peer-group CORE
 neighbor 10.0.0.4 peer-group CORE
 bgp listen range 10.1.0.0/16 peer-group CORE
 address-family ipv4 unicast
  no neighbor 10.0.0.3 activate
 address-family ipv6 unicast
  neighbor CORE activate
  no neighbor 10.0.0.4 activate
 address-family l2vpn evpn
  neighbor 10.0.0.4 activate
`)
	wantFams(t, "member", afFams(t, c, "10.0.0.2"), "ipv4", "ipv6")
	wantFams(t, "member out of ipv4", afFams(t, c, "10.0.0.3"), "ipv6")
	wantFams(t, "member with its own families", afFams(t, c, "10.0.0.4"), "ipv4", "evpn")
	dyn, ok := c.BGP.dynamicNeighbor(ip("10.1.2.3"), func(ListenRange) int { return 0 })
	if !ok {
		t.Fatal("no dynamic neighbor")
	}
	wantFams(t, "dynamic neighbor", dyn.Families, "ipv4", "ipv6")

	// the group out of ipv4: members follow it unless they say otherwise
	c = afParse(t, afHead+" neighbor CORE peer-group\n neighbor CORE remote-as 65000\n neighbor 10.0.0.2 peer-group CORE\n neighbor 10.0.0.3 peer-group CORE\n"+
		" bgp listen range 10.1.0.0/16 peer-group CORE\n address-family ipv4 unicast\n  no neighbor CORE activate\n  neighbor 10.0.0.3 activate\n"+
		" address-family vpnv4 unicast\n  neighbor CORE activate\n")
	wantFams(t, "member", afFams(t, c, "10.0.0.2"), "ipv4-vpn")
	wantFams(t, "member back in ipv4", afFams(t, c, "10.0.0.3"), "ipv4", "ipv4-vpn")
	dyn, _ = c.BGP.dynamicNeighbor(ip("10.1.2.3"), func(ListenRange) int { return 0 })
	wantFams(t, "dynamic neighbor", dyn.Families, "ipv4-vpn")
}

func TestBGPAFVRFNeighbors(t *testing.T) {
	text := "router-id 1.1.1.1\nvrf definition red\n rd 65000:1\n" +
		"router bgp 65000\n bgp default ipv4-unicast\n address-family ipv4 vrf red\n  neighbor 10.9.0.2 remote-as 65009\n  neighbor 10.9.0.3 remote-as 65010\n  no neighbor 10.9.0.3 activate\n" +
		" address-family ipv6 vrf red\n  neighbor 10.9.0.2 remote-as 65009\n  neighbor 10.9.0.2 activate\n  neighbor 10.9.0.3 remote-as 65010\n  neighbor 10.9.0.3 activate\n"
	c := afParse(t, text)
	bc := c.vrfBGPConfig(&c.VRFs[0])
	got := map[string][]string{}
	for _, n := range bc.Neighbors {
		got[n.Address] = bc.effective(n).Families
	}
	wantFams(t, "vrf neighbor", got["10.9.0.2"], "ipv4", "ipv6")
	wantFams(t, "vrf neighbor out of ipv4", got["10.9.0.3"], "ipv6")
	if !strings.Contains(renderIOS(c), "  no neighbor 10.9.0.3 activate\n") {
		t.Errorf("vrf deactivation not written:\n%s", renderIOS(c))
	}
	// deactivated everywhere: still configured, in no family
	c = afParse(t, strings.Replace(text, "  neighbor 10.9.0.3 activate\n", "  no neighbor 10.9.0.3 activate\n", 1))
	bc = c.vrfBGPConfig(&c.VRFs[0])
	for _, n := range bc.Neighbors {
		if n.Address == "10.9.0.3" && len(bc.effective(n).Families) != 0 {
			t.Errorf("vrf neighbor deactivated everywhere: %v", bc.effective(n).Families)
		}
	}
}

// Configurations from before activation states keep their families, in JSON and in text.
func TestBGPAFMigration(t *testing.T) {
	c, err := parseConfig([]byte(`{"router_id":"1.1.1.1","bgp":{"asn":65000,"neighbors":[
		{"address":"10.0.0.2","remote_as":65002},
		{"address":"2001:db8::2","remote_as":65003},
		{"address":"10.0.0.3","remote_as":65004,"families":["evpn"]},
		{"address":"10.0.0.4","remote_as":65000,"peer_group":"G"},
		{"address":"10.0.0.5","remote_as":65000,"peer_group":"G","families":["ipv4-vpn"]},
		{"address":"10.0.0.6","remote_as":65000,"peer_group":"H"}],
		"peer_groups":{"G":{"families":["ipv4","rtfilter"]},"H":{}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.BGP.DefaultIPv4Unicast == nil || !*c.BGP.DefaultIPv4Unicast {
		t.Fatal("migration must set bgp default ipv4-unicast")
	}
	for addr, want := range map[string][]string{"10.0.0.2": {"ipv4", "ipv6"}, "2001:db8::2": {"ipv4", "ipv6"}, "10.0.0.3": {"evpn"},
		"10.0.0.4": {"ipv4", "rtfilter"}, "10.0.0.5": {"ipv4-vpn"}, "10.0.0.6": {"ipv4", "ipv6"}} {
		wantFams(t, addr, afFams(t, c, addr), want...)
	}
	text := renderIOS(c)
	for _, l := range []string{" bgp default ipv4-unicast\n", "  no neighbor 10.0.0.3 activate\n", "  no neighbor 10.0.0.5 activate\n", "  neighbor H activate\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("missing %q:\n%s", l, text)
		}
	}
	again := afParse(t, text)
	if !jsonEqual(canonicalConfig(c), canonicalConfig(again)) {
		t.Error("migrated configuration does not round trip")
	}
	// text without the marker line is the old rule too
	old := afParse(t, "router-id 1.1.1.1\nrouter bgp 65000\n neighbor 2001:db8::2 remote-as 65003\n neighbor 10.0.0.3 remote-as 65004\n address-family l2vpn evpn\n  neighbor 10.0.0.3 activate\n")
	wantFams(t, "old text", afFams(t, old, "2001:db8::2"), "ipv4", "ipv6")
	wantFams(t, "old text, EVPN only", afFams(t, old, "10.0.0.3"), "evpn")
	// a configuration that was never parsed renders with explicit states too
	raw := &Config{RouterID: "1.1.1.1", BGP: &BGPConfig{ASN: 65000, Neighbors: []NeighborConfig{{Address: "10.0.0.2", RemoteAS: 65002}}}}
	if got := renderIOS(raw); !strings.Contains(got, "address-family ipv6 unicast\n  neighbor 10.0.0.2 activate") || raw.BGP.DefaultIPv4Unicast != nil {
		t.Errorf("unparsed configuration:\n%s", got)
	}
	if _, err := parseConfig([]byte(`{"router_id":"1.1.1.1","bgp":{"asn":1,"default_ipv4_unicast":true,"neighbors":[{"address":"10.0.0.2","remote_as":2,"families":["ipv6"],"deactivated_families":["ipv6"]}]}}`)); err == nil {
		t.Error("a family both activated and deactivated must be rejected")
	}
}

// The OPEN messages of every configuration at hand carry the same multiprotocol
// capabilities as before activation states: the lab and labnet configurations and the
// older releases' configurations.
func TestBGPAFOldConfigurationsNegotiateTheSame(t *testing.T) {
	var files []string
	for _, g := range []string{"lab/*.json", "lab/*/*.json", "lab/*.cfg", "lab/*/*.cfg", "labnet/*/config.json", "testdata/config-compat/*"} {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	peerFams := func(bg *BGPConfig, n NeighborConfig) []string {
		p, err := (&BGP{cfg: bg}).buildPeer(n)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range p.families {
			out = append(out, f.String())
		}
		sort.Strings(out)
		return out
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, ".expected") || strings.Contains(f, "-small-anchor") || strings.Contains(f, "-bgp-prefix-sid") || // all are younger than activation states
			strings.Contains(f, "vrfgroup") || strings.Contains(f, "-vrf-peer-groups") || strings.Contains(f, "-vrf-group-undefined") {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		raw := &Config{}
		if isJSONConfig(data) {
			err = json.Unmarshal(data, raw)
		} else {
			raw, err = iosToConfig(string(data))
		}
		now, err2 := configFromBytes(data)
		if err != nil || err2 != nil || raw.BGP == nil || now.BGP == nil {
			continue
		}
		if !raw.BGP.legacyActivation() {
			t.Fatalf("%s already has activation states", f)
		}
		for i, n := range raw.BGP.Neighbors {
			old, cur := peerFams(raw.BGP, raw.BGP.effective(n)), peerFams(now.BGP, now.BGP.effective(now.BGP.Neighbors[i]))
			if !slices.Equal(old, cur) {
				t.Errorf("%s: neighbor %s negotiated %v, now %v", f, n.Address, old, cur)
			}
			checked++
		}
		for _, lr := range raw.BGP.ListenRanges {
			a := netip.MustParsePrefix(lr.Prefix).Addr().Next()
			o, _ := raw.BGP.dynamicNeighbor(a, func(ListenRange) int { return 0 })
			n, _ := now.BGP.dynamicNeighbor(a, func(ListenRange) int { return 0 })
			if old, cur := peerFams(raw.BGP, o), peerFams(now.BGP, n); !slices.Equal(old, cur) {
				t.Errorf("%s: dynamic neighbor in %s negotiated %v, now %v", f, lr.Prefix, old, cur)
			}
			checked++
		}
		for i, v := range raw.VRFs {
			if v.BGP == nil {
				continue
			}
			bc := now.vrfBGPConfig(&now.VRFs[i])
			for j, n := range v.BGP.Neighbors {
				old := n.Families
				if len(old) == 0 {
					old = []string{"ipv4", "ipv6"}
				}
				oldFams := peerFams(&BGPConfig{ASN: bc.ASN}, NeighborConfig{Address: n.Address, Interface: n.Interface, RemoteAS: 1, Families: old})
				if cur := peerFams(bc, bc.effective(bc.Neighbors[j])); !slices.Equal(oldFams, cur) {
					t.Errorf("%s: vrf %s neighbor %s negotiated %v, now %v", f, v.Name, n.Address, oldFams, cur)
				}
				checked++
			}
		}
	}
	if checked < 20 {
		t.Fatalf("only %d neighbors compared", checked)
	}
	t.Logf("%d neighbors compared in %d files", checked, len(files))
}

// configure terminal: "no neighbor X activate" stays, and a new BGP instance follows IOS.
func TestCLIBGPActivate(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.mustApply(t, "router bgp 65000", "neighbor 2001:db8::2 remote-as 65002", "neighbor 10.0.0.2 remote-as 65003",
		"address-family ipv6 unicast", "neighbor 2001:db8::2 activate", "end")
	c := e.r.config()
	wantFams(t, "new instance, IPv6 neighbor", afFams(t, c, "2001:db8::2"), "ipv4", "ipv6")
	wantFams(t, "new instance, IPv4 neighbor", afFams(t, c, "10.0.0.2"), "ipv4")
	e.mustApply(t, "router bgp 65000", "address-family ipv4 unicast", "no neighbor 2001:db8::2 activate", "exit-address-family",
		"address-family ipv6 unicast", "no neighbor 2001:db8::2 activate", "end")
	c = e.r.config()
	wantFams(t, "deactivated in both", afFams(t, c, "2001:db8::2"))
	run := e.r.runningIOS()
	if !strings.Contains(run, "  no neighbor 2001:db8::2 activate\n") || strings.Contains(run, "\n  neighbor 2001:db8::2 activate\n") {
		t.Errorf("running configuration:\n%s", run)
	}
	e.mustApply(t, "router bgp 65000", "address-family ipv4 unicast", "neighbor 2001:db8::2 activate", "end")
	wantFams(t, "activated again", afFams(t, e.r.config(), "2001:db8::2"), "ipv4")
	if run := e.r.runningIOS(); strings.Contains(run, "no neighbor 2001:db8::2 activate") {
		t.Errorf("the deactivation stayed:\n%s", run)
	}
	// removing the neighbor removes its deactivations too
	e.mustApply(t, "router bgp 65000", "address-family ipv4 unicast", "no neighbor 10.0.0.2 activate", "exit-address-family", "no neighbor 10.0.0.2 remote-as 65003", "end")
	if run := e.r.runningIOS(); strings.Contains(run, "10.0.0.2") {
		t.Errorf("neighbor left behind:\n%s", run)
	}
	e.mustApply(t, "router bgp 65000", "no bgp default ipv4-unicast", "neighbor 10.0.0.7 remote-as 65007", "end")
	wantFams(t, "existing neighbors keep IPv4", afFams(t, e.r.config(), "2001:db8::2"), "ipv4")
	wantFams(t, "a new neighbor without the default", afFams(t, e.r.config(), "10.0.0.7"))
}

// Live: deactivating a family on an established session resets it, and the family's
// routes go in both directions; activating it brings them back.
func TestBGPAFLiveChange(t *testing.T) {
	t.Parallel()
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ribA, ribB := loopRIB(), loopRIB()
	on := true
	cfgA := func(fams ...string) *BGPConfig {
		return &BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1, DefaultIPv4Unicast: &on,
			Networks: []string{"10.10.0.0/16", "2001:db8:10::/48"},
			Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1",
				NextHopIPv6: "2001:db8::a", Families: fams}}}
	}
	a, err := newBGP(cfgA("ipv4", "ipv6"), ip("1.1.1.1"), ribA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1, DefaultIPv4Unicast: &on,
		Networks:  []string{"10.20.0.0/16", "2001:db8:20::/48"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true, NextHopIPv6: "2001:db8::b", Families: []string{"ipv4", "ipv6"}}}}, ip("2.2.2.2"), ribB)
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)
	waitFor(t, 10*time.Second, "both families", func() bool {
		return selected(ribA, "2001:db8:20::/48") != nil && selected(ribB, "2001:db8:10::/48") != nil && selected(ribA, "10.20.0.0/16") != nil
	})

	off := cfgA()
	off.Neighbors[0].Deactivated = []string{"ipv6"}
	if err := a.reconfigure(off, nil, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "IPv6 routes gone both ways, IPv4 back", func() bool {
		return selected(ribA, "2001:db8:20::/48") == nil && selected(ribB, "2001:db8:10::/48") == nil &&
			selected(ribA, "10.20.0.0/16") != nil && selected(ribB, "10.10.0.0/16") != nil
	})
	if st := a.NeighborStatus(); !slices.Equal(st[0].Families, []string{"ipv4-unicast"}) || !slices.Equal(st[0].Configured, []string{"ipv4-unicast"}) {
		t.Errorf("after deactivation: %+v", st[0])
	}
	if err := a.reconfigure(cfgA("ipv4", "ipv6"), nil, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "IPv6 back", func() bool {
		return selected(ribA, "2001:db8:20::/48") != nil && selected(ribB, "2001:db8:10::/48") != nil
	})
}

func TestCLIShowBGPNeighborFamilies(t *testing.T) {
	_, c, out := newFakeRouter(t)
	cliRun(t, c, out, "show bgp all summary")
	if !strings.Contains(out.String(), "Summary:") {
		t.Errorf("show bgp all summary:\n%s", out)
	}
	out.Reset()
	cliRun(t, c, out, "show ip bgp neighbors")
	if !strings.Contains(out.String(), "Address families configured:") {
		t.Errorf("show ip bgp neighbors:\n%s", out)
	}
}
