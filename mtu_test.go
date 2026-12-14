package main

import (
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const mtuConfig = `router-id 192.0.2.1
!
interface Dialer0
 mtu 1500
 source interface eth0.35
 ppp chap hostname alice
!
interface eth0
 mtu 1508
!
interface eth1
 mtu 9000
 ip address 10.0.0.1 255.255.255.0
 mpls ip
!
interface eth0.35
 mtu 1508
!
`

func TestMTUConfig(t *testing.T) {
	c, err := parseIOS(mtuConfig)
	if err != nil {
		t.Fatal(err)
	}
	d, err := parseIOS(renderIOS(c))
	if err != nil {
		t.Fatal(err, renderIOS(c))
	}
	if !reflect.DeepEqual(c, d) {
		t.Fatal("round trip changed the configuration:\n" + renderIOS(c))
	}
	want := map[string]int{"eth0": 1508, "eth0.35": 1508, "eth1": 9000} // not the dialer: pppd creates it
	if got := c.kernelMTUs(); !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	entries, err := c.pppSessions()
	if err != nil || len(entries) != 1 || entries[0].sessionMTU() != 1500 {
		t.Fatal(entries, err)
	}
}

func TestMTUPPPoESession(t *testing.T) {
	for _, tc := range []struct {
		text string
		want int
	}{
		{"pppoe client eth0 dial0 alice\n", 1492},
		// a small port lowers the default session MTU
		{"interface eth0\n mtu 1400\n!\npppoe client eth0 dial0 alice\n", 1392},
		// a large port alone does not raise it
		{"interface eth0\n mtu 9000\n!\npppoe client eth0 dial0 alice\n", 1492},
		{"interface dial0\n mtu 1400\n!\npppoe client eth0 dial0 alice\n", 1400},
		{"pppoe server eth0 10.0.0.1 10.0.0.2 1\n", 1492},
		{"interface eth0\n mtu 1508\n!\npppoe server eth0 10.0.0.1 10.0.0.2 1\n", 1500},
	} {
		c, err := parseIOS("router-id 192.0.2.1\n" + tc.text)
		if err != nil {
			t.Fatal(tc.text, err)
		}
		entries, err := c.pppSessions()
		if err != nil || entries[0].sessionMTU() != tc.want {
			t.Errorf("%q: got %d, want %d (%v)", tc.text, entries[0].sessionMTU(), tc.want, err)
		}
	}
}

func TestMTUValidation(t *testing.T) {
	for text, want := range map[string]string{
		"interface eth0\n mtu 60\n":                                                                                 "Invalid input",
		"interface eth0\n mtu 9217\n":                                                                               "Invalid input",
		"interface eth0\n mtu 1200\n ipv6 address 2001:db8::1/64\n":                                                 "1280-9216",
		"interface eth0.5\n mtu 9000\n":                                                                             `needs "mtu 9000" or more on eth0`,
		"interface eth0\n mtu 1600\n!\ninterface eth0.5\n mtu 9000\n":                                               "larger than the mtu 1600",
		"interface Dialer0\n mtu 1500\n source interface eth0\n ppp chap hostname a\n":                              `needs "mtu 1508" or more on eth0`,
		"interface eth0\n mtu 1400\n!\ninterface dial0\n mtu 1400\n!\npppoe client eth0 dial0 a\n":                  "does not fit",
		"interface Tunnel1\n mtu 1400\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2\n tunnel mtu 1300\n": "conflicts with tunnel mtu",
		"interface eth1\n mtu 9000\n channel-group 1 mode active\n":                                                 "port-channel 1",
		"interface eth0\n mtu 100\n!\npppoe server eth0 10.0.0.1 10.0.0.2 1\n":                                      "at least 136",
	} {
		_, err := parseIOS("router-id 192.0.2.1\n" + text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", text, err, want)
		}
	}
}

// JSON skips the command line's range check.
func TestMTUJSONRange(t *testing.T) {
	_, err := parseConfig([]byte(`{"router_id":"192.0.2.1","interfaces":[{"name":"eth0","mtu":20000}]}`))
	if err == nil || !strings.Contains(err.Error(), "68-9216") {
		t.Fatal(err)
	}
}

// fakeMTUs is a kernel with just interface MTUs.
type fakeMTUs struct {
	links map[string]linkMTU
	cmds  []string
	fail  bool
}

func (f *fakeMTUs) keeper() *mtuKeeper {
	return newMTUKeeper(func(n string) (linkMTU, bool) {
		l, ok := f.links[n]
		return l, ok
	}, func(args ...string) ([]byte, error) {
		name, v := args[4], args[6]
		f.cmds = append(f.cmds, name+" "+v)
		if f.fail {
			return []byte("RTNETLINK answers: Invalid argument"), errors.New("exit status 2")
		}
		l := f.links[name]
		l.mtu, _ = strconv.Atoi(v)
		f.links[name] = l
		return nil, nil
	})
}

func (f *fakeMTUs) take() []string {
	c := f.cmds
	f.cmds = nil
	return c
}

func TestMTUKeeper(t *testing.T) {
	f := &fakeMTUs{links: map[string]linkMTU{"eth0": {1, 1500}, "eth0.5": {2, 1500}, "sw0": {3, 1500}, "vlan10": {4, 1500}}}
	k := f.keeper()
	want := map[string]int{"eth0.5": 9000, "eth0": 9000, "vlan10": 9000, "eth9": 9000}
	k.apply(want, nil)
	// parents first, the switch bridge raised for its SVI, the missing device skipped
	if got := f.take(); !slices.Equal(got, []string{"eth0 9000", "eth0.5 9000", "sw0 9000", "vlan10 9000"}) {
		t.Fatal(got)
	}
	k.apply(want, nil)
	if got := f.take(); got != nil {
		t.Fatal("not idempotent", got)
	}
	// an interface that appears later is picked up
	f.links["eth9"] = linkMTU{9, 1500}
	k.apply(want, nil)
	if got := f.take(); !slices.Equal(got, []string{"eth9 9000"}) {
		t.Fatal(got)
	}
	// removing the setting restores what was there before, unless the device was recreated
	f.links["eth9"] = linkMTU{10, 9000}
	k.apply(map[string]int{"eth0": 9000}, nil)
	if got := f.take(); !slices.Equal(got, []string{"eth0.5 1500", "vlan10 1500"}) {
		t.Fatal(got)
	}
	k.apply(nil, nil)
	if got := f.take(); !slices.Equal(got, []string{"eth0 1500"}) {
		t.Fatal(got)
	}
}

func TestMTUKeeperTunnelsAndFailure(t *testing.T) {
	f := &fakeMTUs{links: map[string]linkMTU{"Tunnel1": {1, 1476}, "eth0": {2, 1500}}}
	k := f.keeper()
	// a tunnel's creator resets it, so nothing is restored
	k.apply(map[string]int{"Tunnel1": 1400}, map[string]bool{"Tunnel1": true})
	k.apply(nil, nil)
	if got := f.take(); !slices.Equal(got, []string{"Tunnel1 1400"}) {
		t.Fatal(got)
	}
	// a refused MTU is retried, and stays restorable once it succeeds
	f.fail = true
	k.apply(map[string]int{"eth0": 9000}, nil)
	f.fail = false
	k.apply(map[string]int{"eth0": 9000}, nil)
	k.apply(nil, nil)
	if got := f.take(); !slices.Equal(got, []string{"eth0 9000", "eth0 9000", "eth0 1500"}) {
		t.Fatal(got)
	}
}
