package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const staticLeakConf = `router-id 192.0.2.1
vrf definition LAN
 route-target export 65001:200
vrf definition WAN
 route-target import 65001:200
ip route vrf LAN 0.0.0.0 0.0.0.0 198.51.100.1
ip route vrf LAN 203.0.113.0 255.255.255.0 198.51.100.1
`

// The production case: VRF WAN imports the LAN's networks, and the LAN's static default
// must not take the place of the WAN's own. On IOS a static route leaves its VRF only when
// BGP has it there.
func TestStaticRoutesLeakOnlyWhenRedistributed(t *testing.T) {
	c, err := parseIOS(staticLeakConf)
	if err != nil {
		t.Fatal(err)
	}
	lan, wan := newMainRIB(nil), newMainRIB(nil)
	ribs := map[string]*MainRIB{"LAN": lan, "WAN": wan}
	lan.Set(&Route{Prefix: pfx("198.51.100.0/24"), Proto: "connected", Ifindex: 3})
	for _, p := range []string{"0.0.0.0/0", "203.0.113.0/24"} {
		lan.Set(&Route{Prefix: pfx(p), Proto: "static", Distance: distStatic, NextHop: netip.MustParseAddr("198.51.100.1")})
	}
	lanBGP, _, _ := softBGP(t, nil, NeighborConfig{})
	l := newVRFLeaker(func(n string) *MainRIB { return ribs[n] })
	l.bgpOf = func(n string) *BGP {
		if n == "LAN" {
			return lanBGP
		}
		return nil
	}
	leaked := func() string {
		var got []string
		for _, r := range wan.Selected() {
			got = append(got, r.Prefix.String())
		}
		return strings.Join(got, " ")
	}
	l.configure(nil, c)
	if got := leaked(); got != "198.51.100.0/24" {
		t.Errorf("leaked %q", got)
	}
	if st := l.status(); len(st) != 1 || st[0].StaticsHeld != 2 {
		t.Errorf("status %+v", st)
	}
	// in the VRF's BGP, by redistribute or network
	lanBGP.mu.Lock()
	lanBGP.originateRedist(Route{Prefix: pfx("203.0.113.0/24"), Proto: "static"})
	lanBGP.mu.Unlock()
	l.sync()
	if got := leaked(); got != "198.51.100.0/24 203.0.113.0/24" {
		t.Errorf("one redistributed: leaked %q", got)
	}
	// without BGP, by the line
	if c, err = parseIOS(strings.Replace(staticLeakConf, " route-target export", " export static\n route-target export", 1)); err != nil {
		t.Fatal(err)
	}
	l.configure(nil, c)
	if got := leaked(); got != "0.0.0.0/0 198.51.100.0/24 203.0.113.0/24" {
		t.Errorf("export static: leaked %q", got)
	}
	if st := l.status(); st[0].StaticsHeld != 0 {
		t.Errorf("status %+v", st)
	}
}

// What an older release saved goes on leaking static routes, and says so from then on;
// what this release saved, or somebody types, does not.
func TestStaticLeaksOfOlderConfigurations(t *testing.T) {
	load := func(text string) *Config {
		t.Helper()
		f := filepath.Join(t.TempDir(), "startup")
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := loadConfig(f)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	line := func(c *Config) string {
		switch s := renderIOS(c); {
		case strings.Contains(s, " no export static\n"):
			return "no"
		case strings.Contains(s, " export static\n"):
			return "yes"
		}
		return ""
	}
	typed, err := parseIOS(staticLeakConf)
	if err != nil {
		t.Fatal(err)
	}
	if line(typed) != "no" {
		t.Errorf("typed: %q", line(typed))
	}
	if c := load(renderIOS(typed)); line(c) != "no" {
		t.Errorf("typed, saved and loaded: %q", line(c))
	}
	old := load(staticLeakConf)
	if line(old) != "yes" || !leakPairs(old)[0].Statics {
		t.Errorf("older file: %q", line(old))
	}
	if c := load(renderIOS(old)); line(c) != "yes" {
		t.Errorf("older file, saved again: %q", line(c))
	}
	js := `{"router_id":"192.0.2.1","vrfs":[{"name":"LAN","export_rt":["65001:200"],"static_routes":[{"prefix":"0.0.0.0/0","next_hop":"198.51.100.1"}]},{"name":"WAN","import_rt":["65001:200"]}]}`
	if c := load(js); line(c) != "yes" {
		t.Errorf("older JSON file: %q", line(c))
	}
	if c := load(strings.Replace(js, `"LAN",`, `"LAN","export_static":false,`, 1)); line(c) != "no" {
		t.Errorf("JSON with the field: %q", line(c))
	}
	// where it makes no difference nothing is written
	redist := staticLeakConf + "router bgp 65001\n address-family ipv4 vrf LAN\n  redistribute static\n exit-address-family\n"
	for name, s := range map[string]string{
		"nobody imports":          strings.Replace(staticLeakConf, "route-target import 65001:200", "route-target import 65001:9", 1),
		"no static routes":        strings.ReplaceAll(staticLeakConf, "ip route vrf LAN", "ip route vrf WAN"),
		"redistributed in BGP":    redist,
		"static routes of global": strings.ReplaceAll(staticLeakConf, "ip route vrf LAN", "ip route"),
	} {
		if c := load(s); line(c) != "" {
			t.Errorf("%s: %q", name, line(c))
		}
	}
}
