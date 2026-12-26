package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// fakeMember is a kernel for the VRF membership: masters by name, addresses, and a
// log of what was done in which order.
type fakeMember struct {
	vrfDataplane
	masters map[string]string
	address map[string][]netip.Prefix
	ll      map[string][]netip.Prefix
	downIfs map[string]bool
	keep    map[string]string
	names   map[int]string // VRF devices
	log     []string
	fail    bool
}

func (f *fakeMember) exists(n string) bool                  { _, ok := f.masters[n]; return ok }
func (f *fakeMember) up(n string) bool                      { return !f.downIfs[n] }
func (f *fakeMember) master(n string) string                { return f.masters[n] }
func (f *fakeMember) addrs(n string) []netip.Prefix         { return slices.Clone(f.address[n]) }
func (f *fakeMember) lostLinkLocal(n string) []netip.Prefix { return f.ll[n] }
func (f *fakeMember) addAddr(n string, p netip.Prefix) error {
	if !slices.Contains(f.address[n], p) { // setting one again changes nothing
		f.log = append(f.log, n+" add "+p.String())
		f.address[n] = append(f.address[n], p)
	}
	return nil
}
func (f *fakeMember) delAddr(n string, p netip.Prefix) error {
	f.log = append(f.log, n+" del "+p.String())
	f.address[n] = slices.DeleteFunc(f.address[n], func(q netip.Prefix) bool { return p == q })
	return nil
}
func (f *fakeMember) keepAddr(n string) (string, error) {
	if v, ok := f.keep[n]; ok {
		return v, nil
	}
	return "0", nil
}
func (f *fakeMember) setKeepAddr(n, v string) error { f.keep[n] = v; return nil }
func (f *fakeMember) Enslave(n string, idx int, up bool) error {
	if f.fail {
		return errors.New("refused")
	}
	f.masters[n] = f.names[idx]
	s := n + " into [" + f.names[idx] + "]"
	if up {
		s += " up"
	}
	f.log = append(f.log, s)
	return nil
}
func (f *fakeMember) take() []string { l := f.log; f.log = nil; return l }

func memberRouter(f *fakeMember) *Router {
	f.keep = map[string]string{}
	if f.address == nil {
		f.address = map[string][]netip.Prefix{}
	}
	r := &Router{st: newUnitState(), vrfdp: f, mrib: newMainRIB(nil)}
	r.st.member = f
	for idx, n := range f.names {
		r.st.vrfIdx[n] = idx
	}
	return r
}

func memberConfig(t *testing.T, ifaces string) *Config {
	t.Helper()
	c, err := parseIOS("router-id 192.0.2.1\nvrf definition red\n!\nvrf definition blue\n!\n" + ifaces)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func pfxs(ss ...string) (out []netip.Prefix) {
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// The bug behind an outage: "no master" was sent as a message without the attribute,
// which the kernel takes as "no change".
func TestSetMasterMsgDetaches(t *testing.T) {
	for _, master := range []int{0, 7} {
		b := setMasterMsg(3, master)
		if got := binary.NativeEndian.Uint32(b[4:]); got != 3 {
			t.Errorf("ifindex %d", got)
		}
		a := b[16:]
		if len(a) != 8 || binary.NativeEndian.Uint16(a[2:]) != 10 || binary.NativeEndian.Uint32(a[4:]) != uint32(master) {
			t.Errorf("master %d: attributes % x", master, a)
		}
	}
}

func TestLocalRouteMsg(t *testing.T) {
	b := localRouteMsg(netip.MustParseAddr("192.0.2.1"), 5, 1002)
	if b[0] != 2 || b[1] != 32 || b[4] != 0 || b[6] != 255 || b[7] != 2 {
		t.Errorf("IPv4 rtmsg % x", b[:12])
	}
	b = localRouteMsg(netip.MustParseAddr("2001:db8::1"), 5, 255)
	if b[0] != 10 || b[1] != 128 || b[4] != 255 || b[7] != 2 {
		t.Errorf("IPv6 rtmsg % x", b[:12])
	}
}

func TestMembershipFollowsTheKernel(t *testing.T) {
	const plain = "interface eth1\n ip address 192.0.2.1 255.255.255.0\n ipv6 address 2001:db8:1::1/64\n!\n" +
		"interface eth2\n description port\n!\ninterface eth3\n ip address 198.51.100.1 255.255.255.0\n!\ninterface wg0\n ip address 10.0.0.1 255.255.255.0\n"
	f := &fakeMember{names: map[int]string{7: "red", 8: "blue"},
		// eth1 and eth2 drifted; eth3 is a port of someone's bridge, wg0 in someone's VRF
		masters: map[string]string{"eth1": "red", "eth2": "blue", "eth3": "br9", "wg0": "other", "eth9": "red"},
		address: map[string][]netip.Prefix{"eth1": pfxs("192.0.2.1/24", "2001:db8:1::1/64", "fe80::1/64")},
		ll:      map[string][]netip.Prefix{"eth1": pfxs("fe80::77/64")}}
	r := memberRouter(f)
	c := memberConfig(t, plain)
	if why := r.ifaceDrift(c); !strings.Contains(why, "eth1 is still in VRF red") {
		t.Errorf("drift %q", why)
	}
	if err := r.applyIfaces(c); err != nil {
		t.Fatal(err)
	}
	// nothing was applied before by this process: the kernel's state decides. The IPv4
	// address of a link that is up moves with it.
	want := []string{"eth1 del 2001:db8:1::1/64", "eth1 into []", "eth1 add fe80::77/64", "eth2 into []",
		"eth1 add 2001:db8:1::1/64", "eth3 add 198.51.100.1/24", "wg0 add 10.0.0.1/24"}
	if got := f.take(); !reflect.DeepEqual(got, want) {
		t.Errorf("did %q, want %q", got, want)
	}
	if why := r.ifaceDrift(c); why != "" {
		t.Errorf("drift after repair: %q", why)
	}

	if f.keep["eth1"] != "1" || f.keep["eth3"] != "" {
		t.Errorf("keep_addr_on_down %v, want it on eth1 only", f.keep)
	}

	// attach, move and rollback
	in := func(vrf string) *Config {
		return memberConfig(t, strings.Replace(plain, "interface eth1\n", "interface eth1\n vrf forwarding "+vrf+"\n", 1))
	}
	for _, step := range []struct {
		c    *Config
		want string
	}{{in("red"), "eth1 into [red] up"}, {in("blue"), "eth1 into [blue] up"}, {c, "eth1 into []"}} {
		if err := r.applyIfaces(step.c); err != nil {
			t.Fatal(err)
		}
		if got := f.take(); !slices.Contains(got, step.want) || len(got) != 3 {
			t.Errorf("did %q, want %q", got, step.want)
		}
		if err := r.applyIfaces(step.c); err != nil || len(f.take()) != 0 {
			t.Error("a second pass changed something")
		}
	}

	// something else moved a VRF's member
	red := in("red")
	if err := r.applyIfaces(red); err != nil {
		t.Fatal(err)
	}
	f.masters["eth1"] = ""
	if why := r.ifaceDrift(red); why != "eth1 is not in VRF red in the kernel" {
		t.Errorf("drift %q", why)
	}
	// and an interface removed from the configuration leaves too
	f.masters["eth1"] = "red"
	f.take()
	f.fail = true
	if err := r.applyIfaces(memberConfig(t, "")); err != nil {
		t.Fatal(err)
	}
	f.fail = false
	if why := r.ifaceDrift(memberConfig(t, "")); why != "eth1 is still in VRF red in the kernel" {
		t.Errorf("a failed detach is forgotten: drift %q", why)
	}
	if err := r.applyIfaces(memberConfig(t, "")); err != nil {
		t.Fatal(err)
	}
	if f.masters["eth1"] != "" {
		t.Error("an unconfigured interface stayed in the VRF")
	}
	if f.keep["eth1"] != "0" {
		t.Error("keep_addr_on_down was not put back")
	}
	if f.masters["eth9"] != "red" {
		t.Error("an interface that was never configured was taken out")
	}
}

// A link that is down keeps its IPv4 local route in the table it leaves, so its
// addresses go first; and a shut interface is not brought up by joining a VRF.
func TestMembershipOfAShutInterface(t *testing.T) {
	f := &fakeMember{names: map[int]string{7: "red", 8: "blue"}, masters: map[string]string{"eth1": ""},
		address: map[string][]netip.Prefix{"eth1": pfxs("192.0.2.1/24")}, downIfs: map[string]bool{"eth1": true}}
	r := memberRouter(f)
	c := memberConfig(t, "interface eth1\n vrf forwarding red\n ip address 192.0.2.1 255.255.255.0\n shutdown\n")
	if err := r.applyIfaces(c); err != nil {
		t.Fatal(err)
	}
	if got, want := f.take(), []string{"eth1 del 192.0.2.1/24", "eth1 into [red]", "eth1 add 192.0.2.1/24"}; !reflect.DeepEqual(got, want) {
		t.Errorf("did %q, want %q", got, want)
	}
}

// A restart that kept the VRF finds the interface in place: its addresses are not touched.
func TestMembershipKeptOverARestart(t *testing.T) {
	f := &fakeMember{names: map[int]string{7: "red"}, masters: map[string]string{"eth1": "red"},
		address: map[string][]netip.Prefix{"eth1": pfxs("2001:db8:1::1/64")}}
	r := memberRouter(f)
	if err := r.applyIfaces(memberConfig(t, "interface eth1\n vrf forwarding red\n ipv6 address 2001:db8:1::1/64\n")); err != nil {
		t.Fatal(err)
	}
	if got := f.take(); !reflect.DeepEqual(got, []string{"eth1 into [red] up"}) {
		t.Errorf("did %q", got)
	}
}

// An unchanged configuration still repairs drift, once.
func TestReconcileRepairsDrift(t *testing.T) {
	var ran []string
	drift := ""
	u := &unit{name: "x", class: classResource, spec: func(*Config) any { return "same" }, stop: func() {},
		start:  func(*Config) error { return nil },
		update: func(_, _ *Config) error { ran = append(ran, "update"); drift = ""; return nil },
		drift:  func(*Config) string { return drift }}
	rec := newReconciler(func(_, _ *Config) []*unit { return []*unit{u} })
	c := &Config{}
	if _, err := rec.apply(nil, c); err != nil {
		t.Fatal(err)
	}
	if ch, _ := rec.apply(c, c); len(ch) != 0 || len(ran) != 0 {
		t.Errorf("no drift: %v, ran %v", ch, ran)
	}
	drift = "moved"
	ch, err := rec.apply(c, c)
	if err != nil || len(ch) != 1 || ch[0].Action != "resync" || ch[0].Reason != "moved" || ch[0].disruptive() || len(ran) != 1 {
		t.Errorf("changes %v, ran %v, err %v", ch, ran, err)
	}
}

func TestQuietLinks(t *testing.T) {
	c := memberConfig(t, "interface eth1\n shutdown\n!\ninterface eth1.5\n encapsulation dot1q 5\n vrf forwarding red\n!\n"+
		"interface eth2\n!\ninterface Loopback1\n shutdown\n ipv6 address 2001:db8::1/128\n")
	got := quietLinks(c, func(string) uint32 { return 1001 })
	want := map[string][]uint32{"eth1": {255}, "eth1.5": {255, 1001}, "Loopback1": {255}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("quiet %v, want %v", got, want)
	}
	if got := ipv6Links(c); !reflect.DeepEqual(got, []string{"Loopback1"}) {
		t.Errorf("IPv6 links %v", got)
	}
	f := newFakeLinks()
	k := newLinkKeeper(f)
	k.set(map[string]linkWant{"eth1": {Down: true}}, map[string][]uint32{"eth1": {255}, "eth2": {255}}, []string{"eth1", "eth2"})
	k.apply()
	// eth2 is up: it is never silenced, and gets its link-local address
	if got, want := f.take(), []string{"eth1 up=false", "eth1 silent in [255]", "eth2 link-local"}; !reflect.DeepEqual(got, want) {
		t.Errorf("did %q, want %q", got, want)
	}
}

func TestParseIfInet6(t *testing.T) {
	const text = "fe80000000000000505400fffe000001 02 40 20 80     eth1\n" +
		"20010db8000000000000000000000001 02 40 00 80     eth1\n" +
		"fe800000000000000000000000000077 02 40 20 00     eth1\n" + // has a lifetime
		"fe80000000000000505400fffe000002 03 40 20 80     eth2\nbad line\n"
	if got := parseIfInet6(text, "eth1"); !reflect.DeepEqual(got, pfxs("fe80::5054:ff:fe00:1/64")) {
		t.Errorf("got %v", got)
	}
	ll, ok := eui64LinkLocal(net.HardwareAddr{0x52, 0x54, 0, 0, 0, 1})
	if !ok || ll != netip.MustParsePrefix("fe80::5054:ff:fe00:1/64") {
		t.Errorf("EUI-64 %v", ll)
	}
	if _, ok := eui64LinkLocal(nil); ok {
		t.Error("a device without a MAC address got one")
	}
}

func TestAnycastAtRisk(t *testing.T) {
	const text = `20010db8000100000000000000000001 0a 40 00 80     lan0
20010db8000100000000000000000002 0a 40 00 c0     lan0
20010db8000100000000000000000003 0a 40 00 c8     lan0
20010db8000200000000000000000001 0a 40 00 c0     lan0
20010db8000100000000000000000004 0b 40 00 c0     lan1
20010db8000100000000000000000005 0a 80 00 c0     lan0
`
	for _, c := range []struct {
		dev, p string
		want   bool
	}{
		{"lan0", "2001:db8:1::2/64", true},
		{"lan0", "2001:db8:1::1/64", false}, // was counted long ago
		{"lan0", "2001:db8:1::3/64", false}, // a duplicate: waiting does not help
		{"lan0", "2001:db8:2::1/64", false}, // the only one of its subnet
		{"lan1", "2001:db8:1::4/64", false}, // the others are on another port
		{"lan0", "2001:db8:1::5/128", false},
		{"lan0", "10.1.0.1/24", false},
	} {
		if got := anycastAtRisk(text, c.dev, netip.MustParsePrefix(c.p)); got != c.want {
			t.Errorf("%s on %s: %v, want %v", c.p, c.dev, got, c.want)
		}
	}
}
