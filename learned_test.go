package main

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"
)

// learnedRig is the store over a fake kernel and the fake VPP.
func learnedRig(t *testing.T) (*learnedAddrs, *fakeVPP, *vppDP, map[string][]netip.Prefix, *time.Time) {
	d, f, _ := vppRig(t)
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24")}, MTU: 1500},
		"eth2": {Kernel: "NAT", MTU: 1500}})
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.sync()
	f.take()
	at := time.Now()
	kernel := map[string][]netip.Prefix{}
	l := newLearnedAddrs(d)
	l.now = func() time.Time { return at }
	l.set = func(n string, p netip.Prefix, _, _ uint32) error {
		if n == "gone0" {
			return errors.New("no such device")
		}
		if !slices.Contains(kernel[n], p) {
			kernel[n] = append(kernel[n], p)
		}
		return nil
	}
	l.del = func(n string, p netip.Prefix) error {
		kernel[n] = slices.DeleteFunc(kernel[n], func(x netip.Prefix) bool { return x == p })
		return nil
	}
	return l, f, d, kernel, &at
}

// A delegated address is given to VPP on a port it forwards, survives a change of the
// configuration, and leaves VPP when it is withdrawn.
func TestVPPLearnedAddress(t *testing.T) {
	l, f, d, _, _ := learnedRig(t)
	p := netip.MustParsePrefix
	a, b := p("2001:db8:100:7::1/64"), p("2001:db8:200:7::1/64")
	if err := l.replace("eth1", a, 600, 300); err != nil {
		t.Fatal(err)
	}
	if got := f.take(); !reflect.DeepEqual(got, []string{"address add eth1 " + a.String()}) {
		t.Fatalf("delegated: %q", got)
	}
	_ = l.replace("eth1", a, 600, 300) // renewed
	_ = l.replace("eth2", b, 600, 300) // a port in kernel mode: the kernel's alone
	if got := f.take(); len(got) != 0 {
		t.Errorf("renewal and kernel port: %q", got)
	}
	if err := l.replace("gone0", b, 600, 300); err == nil {
		t.Error("an address the kernel refused was accepted")
	}
	// the configuration changes: the learned address stays, also when it is configured too
	conf := func(kernel string, as ...netip.Prefix) map[string]vppIfWant {
		return map[string]vppIfWant{"eth1": {Addrs: as, MTU: 1500}, "eth2": {Kernel: kernel, MTU: 1500}}
	}
	d.setIfaces(conf("NAT", p("10.1.0.2/24")))
	if got := f.take(); !reflect.DeepEqual(got, []string{"address del eth1 10.1.0.1/24", "address add eth1 10.1.0.2/24"}) {
		t.Errorf("configured address changed: %q", got)
	}
	d.setIfaces(conf("NAT", p("10.1.0.2/24"), a))
	d.setIfaces(conf("NAT", p("10.1.0.2/24")))
	if got := f.take(); len(got) != 0 {
		t.Errorf("configured as well: %q", got)
	}
	// eth2 goes to VPP, with the address it learned while the kernel had it
	d.setIfaces(conf("", p("10.1.0.2/24")))
	if got := f.take(); !slices.Contains(got, "address add eth2 "+b.String()) {
		t.Errorf("port moved to VPP: %q", got)
	}
	_ = l.remove("eth1", a)
	if got := f.take(); !reflect.DeepEqual(got, []string{"address del eth1 " + a.String()}) {
		t.Errorf("withdrawn: %q", got)
	}
}

// After a VPP restart the mirrors are new devices without the learned addresses: they get
// them back with what is left of the lifetimes; an address that ran out leaves VPP too.
func TestLearnedAddressRestoreAndExpiry(t *testing.T) {
	l, f, _, kernel, at := learnedRig(t)
	p := netip.MustParsePrefix
	a, v4 := p("2001:db8:100:7::1/64"), p("192.0.2.7/24")
	_ = l.replace("eth1", a, 600, 300)
	_ = l.replace("eth2", v4, 0, 0)
	clear(kernel)
	*at = at.Add(400 * time.Second)
	got := map[string][2]uint32{}
	set := l.set
	l.set = func(n string, p netip.Prefix, valid, pref uint32) error {
		got[n+" "+p.String()] = [2]uint32{valid, pref}
		return set(n, p, valid, pref)
	}
	present := func(n string) []netip.Prefix { return kernel[n] }
	l.restore(present)
	if want := map[string][2]uint32{"eth1 " + a.String(): {200, 0}, "eth2 " + v4.String(): {0, 0}}; !reflect.DeepEqual(got, want) {
		t.Errorf("restored %v, want %v", got, want)
	}
	clear(got)
	l.restore(present)
	if len(got) != 0 {
		t.Errorf("present addresses set again: %v", got)
	}
	// the DHCP client was removed: its address is not put back
	l.forgetIPv4("eth2")
	clear(kernel)
	*at = at.Add(300 * time.Second) // and a has run out
	l.restore(present)
	if len(got) != 0 {
		t.Errorf("forgotten and expired addresses set: %v", got)
	}
	f.take()
	l.mu.Lock()
	life := l.m[learnedAddr{"eth1", a}]
	l.mu.Unlock()
	l.expire(learnedAddr{"eth1", a}, &learnedLife{}) // an older timer, after a renewal
	if ops := f.take(); len(ops) != 0 {
		t.Errorf("stale timer: %q", ops)
	}
	l.expire(learnedAddr{"eth1", a}, life)
	if ops := f.take(); !reflect.DeepEqual(ops, []string{"address del eth1 " + a.String()}) {
		t.Errorf("expired: %q", ops)
	}
}
