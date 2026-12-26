package main

import (
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

// A routed interface whose device was deleted and made again gets its VRF and addresses
// back and comes up; nothing is done to the others.
func TestRoutedInterfaceBack(t *testing.T) {
	c := memberConfig(t, `interface eth1
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
interface eth2
 vrf forwarding red
 ip address 198.51.100.1 255.255.255.0
interface eth3
 ip address 203.0.113.1 255.255.255.0
 shutdown
interface eth4
 ip address 10.4.0.1 255.255.255.0
`)
	f := &fakeMember{masters: map[string]string{"eth1": "", "eth2": "", "eth3": "", "eth4": ""}, names: map[int]string{5: "red", 6: "blue"}}
	r := memberRouter(f)
	r.cfg = c
	index := map[string]int{"red": 5, "blue": 6, "eth1": 11, "eth2": 12, "eth3": 13, "eth4": 14}
	r.st.links = func() map[string]int { return maps.Clone(index) }
	var ups []string
	fail := false
	back := func() []string {
		return r.ifacesBack(func(n string, up bool) error {
			if fail {
				return errors.New("refused")
			}
			ups = append(ups, n)
			return nil
		})
	}
	renew := func(n, master string) { // the device goes and another one comes
		index[n] += 100
		f.masters[n], f.address[n] = master, nil
	}
	if err := r.applyIfaces(c); err != nil {
		t.Fatal(err)
	}
	if got := back(); got != nil {
		t.Fatalf("set up again right after the configuration was applied: %v", got)
	}
	f.take()

	for _, n := range []string{"eth1", "eth2", "eth3"} {
		was := slices.Clone(f.address[n])
		renew(n, "")
		if got := back(); !reflect.DeepEqual(got, []string{n}) {
			t.Fatalf("%s: set up %v", n, got)
		}
		if !reflect.DeepEqual(f.address[n], was) || f.masters[n] != map[string]string{"eth2": "red"}[n] {
			t.Errorf("%s: addresses %v in %q, want %v", n, f.address[n], f.masters[n], was)
		}
		if got := back(); got != nil {
			t.Errorf("%s: again: %v", n, got)
		}
	}
	if !reflect.DeepEqual(ups, []string{"eth1", "eth2"}) {
		t.Errorf("brought up %v: a shut interface stays down", ups)
	}
	for _, l := range f.take() {
		if l[:4] == "eth4" {
			t.Errorf("the other interface was touched: %s", l)
		}
	}

	// in the router's other VRF: moved to where it belongs
	renew("eth1", "blue")
	if got := back(); !reflect.DeepEqual(got, []string{"eth1"}) || f.masters["eth1"] != "" {
		t.Errorf("found in VRF blue: %v, now in %q", got, f.masters["eth1"])
	}
	// somebody's bridge has it: left there, until it is released
	for _, n := range []string{"eth1", "eth2"} {
		renew(n, "br-lab")
	}
	if got := back(); got != nil || f.masters["eth2"] != "br-lab" || len(f.address["eth1"]) != 0 {
		t.Errorf("taken from somebody's bridge: %v", got)
	}
	f.masters["eth1"] = ""
	if got := back(); !reflect.DeepEqual(got, []string{"eth1"}) {
		t.Errorf("released: %v", got)
	}
	// the next configuration change decides
	if err := r.applyIfaces(c); err != nil {
		t.Fatal(err)
	}
	if f.masters["eth2"] != "red" {
		t.Errorf("after a configuration change eth2 is in %q", f.masters["eth2"])
	}
	// an address taken off by hand is not the keeper's business
	f.address["eth4"] = nil
	if got := back(); got != nil || len(f.address["eth4"]) != 0 {
		t.Errorf("an address deleted by hand came back: %v", got)
	}
	// a failure is tried again
	renew("eth4", "")
	fail = true
	if got := back(); got != nil {
		t.Errorf("reported although it failed: %v", got)
	}
	fail = false
	if got := back(); !reflect.DeepEqual(got, []string{"eth4"}) || !slices.Contains(f.address["eth4"], netip.MustParsePrefix("10.4.0.1/24")) {
		t.Errorf("not tried again: %v", got)
	}
	// it is gone, and with it what was known about it
	delete(index, "eth4")
	if got := back(); got != nil {
		t.Errorf("a missing device: %v", got)
	}
}

// Routed subinterfaces go with the interface under them and are made again when it is
// back, with nothing else configured on layer 2.
func TestRoutedSubinterfaceMadeAgain(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\ninterface eth1.7\n encapsulation dot1q 7\n ip address 192.0.2.1 255.255.255.0\n" +
		"interface eth1.8\n encapsulation dot1q 8 second-dot1q 5\n ip address 198.51.100.1 255.255.255.0\n")
	if err != nil {
		t.Fatal(err)
	}
	k := newL2Kernel("eth1", "eth2")
	if err := applyL2With(c, k.run); err != nil {
		t.Fatal(err)
	}
	p := newL2Keeper(c)
	p.links, p.master, p.run, p.alias = k.links, k.master, k.run, func(string) string { return "" }
	p.applied()
	kind := func() map[string]string {
		out := map[string]string{}
		for n, d := range k.devs {
			out[n] = d.kind + " " + d.parent
		}
		return out
	}
	was := kind()
	if len(was) != 5 { // with the device of the outer tag
		t.Fatalf("the rig: %v", was)
	}
	k.del("eth1")
	if back := p.pass(); back != nil {
		t.Errorf("made again without the interface under them: %v", back)
	}
	k.add("eth1")
	if back := p.pass(); len(back) != 2 || !maps.Equal(kind(), was) {
		t.Errorf("made %v: %v, want %v", back, kind(), was)
	}
	if back := p.pass(); back != nil {
		t.Errorf("again: %v", back)
	}

	// they do not bring up an interface that is shut
	c, err = parseIOS("router-id 1.1.1.1\ninterface eth1\n ip address 10.0.0.1 255.255.255.0\n shutdown\ninterface eth1.7\n encapsulation dot1q 7\n" +
		"interface eth1.8\n encapsulation dot1q 8 second-dot1q 5\n")
	if err != nil {
		t.Fatal(err)
	}
	k = newL2Kernel("eth1")
	if err := applyL2With(c, k.run); err != nil {
		t.Fatal(err)
	}
	if k.devs["eth1"].up || k.devs["eth1.7"] == nil || k.devs["eth1.8"] == nil {
		t.Errorf("eth1 is shut: %+v", k.devs["eth1"])
	}
}

// The interface that gets a subnet several have must not depend on the order they came in.
func TestConnectedBefore(t *testing.T) {
	order := []string{"eth1", "lan1", "wg0", "Loopback0", "Loopback7"}
	for i, a := range order {
		for j, b := range order {
			if got := connectedBefore(a, b); got != (i < j) {
				t.Errorf("connectedBefore(%s, %s) = %v", a, b, got)
			}
		}
	}
}
