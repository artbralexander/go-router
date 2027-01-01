package main

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// A process that crashed leaves its routes in the kernel. The next one removes those of its
// protocol, address family and table, and nothing else.
func TestIGPLeftoverRoutes(t *testing.T) {
	for _, c := range []struct {
		of                     string // whose leftovers
		proto, typ, prefix, nh string
		table, in              uint32
		want                   bool
	}{
		{"babel", "babel", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, true},
		{"babel", "babel", "", "0.0.0.0/0", "10.0.0.2", rtTableMain, rtTableMain, true},
		{"babel", "babel", "", "2001:db8::/32", "fe80::2", rtTableMain, rtTableMain, true},
		{"babel", "babel", "", "10.1.0.0/16", "fe80::2", rtTableMain, rtTableMain, true},
		{"babel", "babel", "unreachable", "10.1.0.0/16", "", rtTableMain, rtTableMain, true},
		{"babel", "babel", "", "10.1.0.0/16", "10.0.0.2", 1001, 1001, true},
		{"babel", "babel", "", "10.1.0.0/16", "10.0.0.2", 1001, rtTableMain, false},
		{"babel", "babel", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, 1001, false},
		{"babel", "static", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, false},
		{"babel", "ospf", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, false},
		{"rip", "rip", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, true},
		{"rip", "rip", "", "10.1.0.0/16", "10.0.0.2", 1001, 1001, true},
		{"rip", "rip", "", "10.1.0.0/16", "10.0.0.2", 1001, rtTableMain, false},
		{"rip", "babel", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, false},
		{"rip", "ripng", "", "2001:db8::/32", "fe80::2", rtTableMain, rtTableMain, false},
		{"ripng", "ripng", "", "2001:db8::/32", "fe80::2", 1001, 1001, true},
		{"eigrp", "eigrp", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, true},
		{"eigrp", "eigrp", "blackhole", "10.0.0.0/8", "", rtTableMain, rtTableMain, true}, // a summary's
		{"eigrp", "eigrp6", "", "2001:db8::/32", "fe80::2", rtTableMain, rtTableMain, false},
		{"eigrp6", "eigrp6", "", "2001:db8::/32", "fe80::2", rtTableMain, rtTableMain, true},
		{"eigrp6", "eigrp", "", "10.1.0.0/16", "10.0.0.2", rtTableMain, rtTableMain, false},
	} {
		rt := &Route{Prefix: pfx(c.prefix), Proto: c.proto, Type: c.typ, Ifindex: 3}
		if c.nh != "" {
			rt.NextHop = ip(c.nh)
		}
		num, family := igpKernelProto(c.of)
		k, ok := parseIGPRoute(routeMsg(rtmNewRoute, rt, c.table), num, family, c.in)
		if ok != c.want {
			t.Errorf("%+v: %v", c, ok)
		}
		if !ok {
			continue
		}
		del := igpDeleteMsg(c.of, k)
		if k.Prefix != rt.Prefix || del[5] != num || del[7] != 0 {
			t.Errorf("%+v: deletes %v, protocol %d, type %d", c, k, del[5], del[7])
		}
	}
	for n := range 12 {
		if _, ok := parseIGPRoute(make([]byte, n), 0, 0, rtTableMain); ok {
			t.Error("a short message")
		}
	}
}

// Who removes them: an instance that starts, unless a live upgrade has handed over its
// predecessor's routes, which are still in use.
func TestDVStartDropsLeftovers(t *testing.T) {
	c, err := parseIOS("vrf definition red\n rd 65001:1\nrouter-id 192.0.2.1\n")
	if err != nil {
		t.Fatal(err)
	}
	red := c.vrfTable("red")
	var gone []string
	kernel := func(table uint32) func(string) ([]grKey, error) {
		return func(proto string) ([]grKey, error) {
			return []grKey{{table, pfx("10.1.0.0/16")}, {table, pfx("10.2.0.0/16")}}, nil
		}
	}
	del := func(proto string) func(grKey) error {
		return func(k grKey) error {
			gone = append(gone, proto+" "+map[uint32]string{rtTableMain: "main", red: "red"}[k.Table]+" "+k.Prefix.String())
			if k.Prefix == pfx("10.1.0.0/16") {
				return errors.New("refused") // the others go all the same
			}
			return nil
		}
	}
	for _, proto := range []string{"rip", "ripng", "eigrp", "eigrp6", "babel"} {
		for _, vrf := range []string{"", "red"} {
			gone = nil
			if l := dvLiveStateIn(c, proto, vrf, kernel, del); l != nil {
				t.Errorf("%s %s: a state from nowhere", proto, vrf)
			}
			in := orStr(vrf, "main")
			if want := []string{proto + " " + in + " 10.1.0.0/16", proto + " " + in + " 10.2.0.0/16"}; !slices.Equal(gone, want) {
				t.Errorf("%s: deleted %q", want, gone)
			}
		}
	}

	gone = nil
	no := false
	none := *c
	none.InstallRoutes = &no
	dvLiveStateIn(&none, "rip", "", kernel, del)
	if len(gone) > 0 {
		t.Errorf("a router that installs no routes deleted %q", gone)
	}

	setLiveStates(map[string]json.RawMessage{"rip vrf red": json.RawMessage("{}")})
	defer setLiveStates(nil)
	liveStatesPrepare(c, kernel, del)
	l := dvLiveStateIn(c, "rip", "red", kernel, del)
	if l == nil || l.sweep == nil || len(gone) > 0 {
		t.Fatalf("a live upgrade: %+v, deleted %q", l, gone)
	}
	l.done(nil)
	eventually(t, 5*time.Second, "the routes that did not come back to go", func() bool { return !igpRestarting() })
}
