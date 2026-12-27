package main

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// fakeLinks is a kernel for the link keeper.
type fakeLinks struct {
	links  map[string]*linkInfo
	eth    map[string]ethSettings
	ethErr error
	log    []string
}

func newFakeLinks() *fakeLinks {
	return &fakeLinks{links: map[string]*linkInfo{
		"eth1": {index: 2, up: true, mac: "52:54:00:00:00:01"},
		"eth2": {index: 3, up: true, mac: "52:54:00:00:00:02"},
	}, eth: map[string]ethSettings{
		"eth1": {Speed: 1000, Duplex: ethDuplexFull, Autoneg: 1},
		"eth2": {Speed: ethSpeedUnknown, Duplex: ethDuplexUnknown, Autoneg: 1},
	}}
}

func (f *fakeLinks) get(name string) (linkInfo, bool) {
	l, ok := f.links[name]
	if !ok {
		return linkInfo{}, false
	}
	return *l, true
}
func (f *fakeLinks) setUp(name string, up bool) error {
	f.log = append(f.log, fmt.Sprintf("%s up=%v", name, up))
	f.links[name].up = up
	return nil
}
func (f *fakeLinks) setMAC(name, mac string) error {
	f.log = append(f.log, name+" mac "+mac)
	f.links[name].mac = mac
	return nil
}
func (f *fakeLinks) subs(port string) (out []string) {
	for _, n := range slices.Sorted(maps.Keys(f.links)) {
		if strings.HasPrefix(n, port+".") {
			out = append(out, n)
		}
	}
	return out
}
func (f *fakeLinks) getEth(name string) (ethSettings, error) { return f.eth[name], nil }
func (f *fakeLinks) setEth(name string, s ethSettings) error {
	if f.ethErr != nil {
		return f.ethErr
	}
	f.log = append(f.log, fmt.Sprintf("%s eth speed=%d duplex=%d autoneg=%d", name, s.Speed, s.Duplex, s.Autoneg))
	f.eth[name] = s
	return nil
}
func (f *fakeLinks) silence(name string, tables []uint32) error {
	f.log = append(f.log, fmt.Sprintf("%s silent in %v", name, tables))
	return nil
}
func (f *fakeLinks) linkLocal(name string) error {
	f.log = append(f.log, name+" link-local")
	return nil
}
func (f *fakeLinks) moveLinkLocal(name, from, to string) error {
	if from != to {
		f.log = append(f.log, name+" link-local of "+from+" to "+to)
	}
	return nil
}
func (f *fakeLinks) followMAC(name, from, to string) error {
	f.log = append(f.log, name+" follows from "+from+" to "+to)
	return nil
}
func (f *fakeLinks) take() []string { l := f.log; f.log = nil; return l }

func TestLinkKeeper(t *testing.T) {
	f := newFakeLinks()
	k := newLinkKeeper(f)
	k.set(map[string]linkWant{"eth1": {Down: true, MAC: "02:00:00:00:00:01", Speed: 100, Duplex: "full"}, "eth9": {Down: true}}, nil, nil)
	k.apply()
	want := []string{"eth1 mac 02:00:00:00:00:01", "eth1 follows from 52:54:00:00:00:01 to 02:00:00:00:00:01", "eth1 eth speed=100 duplex=1 autoneg=0", "eth1 up=false"}
	if got := f.take(); !reflect.DeepEqual(got, want) {
		t.Errorf("first pass %q, want %q", got, want)
	}
	// a second pass changes nothing; someone bringing the link up is undone
	k.apply()
	if got := f.take(); len(got) != 0 {
		t.Errorf("second pass %q", got)
	}
	f.links["eth1"].up = true
	k.apply()
	if got := f.take(); !reflect.DeepEqual(got, []string{"eth1 up=false"}) {
		t.Errorf("after an outside up %q", got)
	}
	// a late device gets its setting
	f.links["eth9"] = &linkInfo{index: 9, up: true}
	k.apply()
	if got := f.take(); !reflect.DeepEqual(got, []string{"eth9 up=false"}) {
		t.Errorf("late device %q", got)
	}
	// removing everything restores what was there
	k.set(nil, nil, nil)
	k.apply()
	got := f.take()
	for _, w := range []string{"eth1 up=true", "eth9 up=true", "eth1 mac 52:54:00:00:00:01", "eth1 eth speed=1000 duplex=1 autoneg=1"} {
		if !slices.Contains(got, w) {
			t.Errorf("restore lacks %q: %q", w, got)
		}
	}
	// a device recreated meanwhile keeps its own defaults
	k.set(map[string]linkWant{"eth2": {Down: true, MAC: "02:00:00:00:00:02"}}, nil, nil)
	k.apply()
	f.take()
	f.links["eth2"] = &linkInfo{index: 30, up: true, mac: "52:54:00:00:00:99"}
	k.set(nil, nil, nil)
	k.apply()
	if got := f.take(); len(got) != 0 {
		t.Errorf("recreated device was touched: %q", got)
	}
}

// The link-local address goes with the MAC address, there and back, while the link is up;
// a link that is down gets it from the kernel later, and gateways have their own way.
func TestLinkKeeperLinkLocalFollowsMAC(t *testing.T) {
	const a, b = "52:54:00:00:00:01", "02:00:5e:10:00:01"
	for _, tc := range []struct {
		up, gateway bool
		set, unset  []string
	}{
		{true, false, []string{"eth1 mac " + b, "eth1 follows from " + a + " to " + b}, []string{"eth1 mac " + a, "eth1 follows from " + b + " to " + a}},
		{false, false, []string{"eth1 mac " + b}, []string{"eth1 mac " + a}},
		{true, true, []string{"eth1 mac " + b, "eth1 link-local of " + a + " to " + b}, []string{"eth1 mac " + a, "eth1 link-local of " + b + " to " + a}},
	} {
		f := newFakeLinks()
		f.links["eth1"].up = tc.up
		k := newLinkKeeper(f)
		k.set(map[string]linkWant{"eth1": {MAC: b, Gateway: tc.gateway}}, nil, nil)
		k.apply()
		if got := f.take(); !slices.Equal(got, tc.set) {
			t.Errorf("%+v: set %q", tc, got)
		}
		k.apply()
		if got := f.take(); len(got) != 0 {
			t.Errorf("%+v: a second pass did %q", tc, got)
		}
		k.set(nil, nil, nil)
		k.apply()
		if got := f.take(); !slices.Equal(got, tc.unset) {
			t.Errorf("%+v: unset %q", tc, got)
		}
	}
}

func TestLinkKeeperEthErrors(t *testing.T) {
	f := newFakeLinks()
	k := newLinkKeeper(f)
	// duplex alone on a link that is down: the speed is unknown
	k.set(map[string]linkWant{"eth2": {Duplex: "full"}}, nil, nil)
	k.apply()
	if n := k.note("eth2"); !strings.Contains(n, "speed unknown") {
		t.Errorf("note %q", n)
	}
	// a driver that refuses
	f.ethErr = errors.New("operation not supported")
	k.set(map[string]linkWant{"eth1": {Speed: 10}}, nil, nil)
	k.apply()
	if n := k.note("eth1"); !strings.Contains(n, "not supported") {
		t.Errorf("note %q", n)
	}
	f.ethErr = nil
	k.apply()
	if n := k.note("eth1"); n != "" {
		t.Errorf("note after success %q", n)
	}
	// "no negotiation auto" keeps speed and duplex
	k.set(map[string]linkWant{"eth1": {NoNeg: true}}, nil, nil)
	f.eth["eth1"] = ethSettings{Speed: 1000, Duplex: ethDuplexFull, Autoneg: 1}
	f.take()
	k.apply()
	if got := f.take(); !reflect.DeepEqual(got, []string{"eth1 eth speed=1000 duplex=1 autoneg=0"}) {
		t.Errorf("no negotiation %q", got)
	}
}

func TestEthtoolCodec(t *testing.T) {
	b := ethtoolGetRequest()
	if len(b) != ethtoolCmdSize || b[0]|b[3] != 1 {
		t.Fatalf("GSET request % x", b)
	}
	// a reply: 25 Gb/s needs speed_hi
	s := ethSettings{Speed: 25000, Duplex: ethDuplexFull, Autoneg: 1, Advertising: 0x20}
	s.raw[15] = 3 // port: kept as it was
	enc := s.encode()
	d, err := decodeEthtoolCmd(enc)
	if err != nil {
		t.Fatal(err)
	}
	if d.Speed != 25000 || d.Duplex != ethDuplexFull || d.Autoneg != 1 || d.Advertising != 0x20 || d.Port != 3 {
		t.Errorf("decoded %+v", d)
	}
	s.Speed = 100000
	if d, _ := decodeEthtoolCmd(s.encode()); d.Speed != 100000 {
		t.Errorf("100G decoded as %d", d.Speed)
	}
	if _, err := decodeEthtoolCmd(make([]byte, 10)); err == nil {
		t.Error("short reply accepted")
	}
	if tgt, _ := ethTarget(ethSettings{Speed: 1000, Duplex: ethDuplexFull, Autoneg: 1}, 0, "", false); tgt.Autoneg != 1 {
		t.Error("no setting changed autoneg")
	}
	if tgt, _ := ethTarget(ethSettings{Speed: 1000, Duplex: ethDuplexUnknown, Autoneg: 1}, 100, "", false); tgt.Duplex != ethDuplexFull || tgt.Speed != 100 {
		t.Errorf("forced speed: %+v", tgt)
	}
}

type fakeNeigh struct {
	devs map[string]bool
	vals map[string]string
	log  []string
}

func (f *fakeNeigh) exists(dev string) bool { return f.devs[dev] }
func (f *fakeNeigh) sysctl(key, val string) error {
	f.vals[key] = val
	f.log = append(f.log, key+"="+val)
	return nil
}
func (f *fakeNeigh) run(args ...string) error {
	f.log = append(f.log, strings.Join(args, " "))
	return nil
}

func TestNeighborKeeper(t *testing.T) {
	c, err := parseIOS(ifaceIOS)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeNeigh{devs: map[string]bool{"eth1": true, "eth5": true}, vals: map[string]string{}}
	k := newNeighKeeper(f)
	k.set(wantNeighbors(c))
	k.apply()
	for _, w := range []string{"net/ipv4/conf/eth1/proxy_arp=1", "net/ipv6/conf/eth1/proxy_ndp=1",
		"-6 neigh replace proxy 2001:db8:9::5 dev eth1",
		"neigh replace 192.168.1.50 lladdr 00:11:22:33:44:55 dev eth1 nud permanent",
		"neigh replace 10.9.0.7 lladdr 00:11:22:33:44:66 dev eth5 nud permanent",
		"neigh replace 2001:db8:1::50 lladdr 00:11:22:33:44:77 dev eth1 nud permanent"} {
		if !slices.Contains(f.log, w) {
			t.Errorf("missing %q in %q", w, f.log)
		}
	}
	f.log = nil
	// removing proxy ND and one entry takes exactly those back
	ic := c.ifaceByName("eth1")
	ic.ProxyND = nil
	c.Neighbors = c.Neighbors[1:]
	k.set(wantNeighbors(c))
	k.apply()
	for _, w := range []string{"-6 neigh del proxy 2001:db8:9::5 dev eth1", "net/ipv6/conf/eth1/proxy_ndp=0", "neigh del 192.168.1.50 dev eth1"} {
		if !slices.Contains(f.log, w) {
			t.Errorf("missing %q in %q", w, f.log)
		}
	}
	if f.vals["net/ipv4/conf/eth1/proxy_arp"] != "1" {
		t.Error("proxy ARP was turned off")
	}
	// stopping the unit turns everything off
	f.log = nil
	k.set(neighSpec{})
	k.apply()
	if f.vals["net/ipv4/conf/eth1/proxy_arp"] != "0" || !slices.Contains(f.log, "neigh del 10.9.0.7 dev eth5") {
		t.Errorf("stop: %q", f.log)
	}
}

func TestParseIPNeigh(t *testing.T) {
	out := `[{"dst":"192.168.1.50","dev":"eth1","lladdr":"00:11:22:33:44:55","state":["PERMANENT"]},` +
		`{"dst":"fe80::1","dev":"eth1","lladdr":"00:11:22:33:44:66","router":null,"state":["STALE"]},` +
		`{"dst":"10.0.0.9","dev":"eth2","state":["FAILED"]}]`
	ns, err := parseIPNeigh([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(ns) != 3 || ns[0].State[0] != "PERMANENT" || !ns[1].Router || ns[2].MAC != "" {
		t.Errorf("%+v", ns)
	}
	if _, err := parseIPNeigh([]byte("not json")); err == nil {
		t.Error("garbage accepted")
	}
}

func TestPlanQinQAndShutdown(t *testing.T) {
	ios := "router-id 1.1.1.1\ninterface eth3.100\n encapsulation dot1q 100 second-dot1q 200\n!\ninterface eth3.101\n encapsulation dot1q 100 second-dot1q 201\n shutdown\n!\n" +
		"interface eth3.300\n encapsulation dot1ad 300\n!\nend\n"
	cmds := plan(t, ios, l2State{})
	has(t, cmds,
		"ip link add link eth3 name eth3.q100 type vlan id 100",
		"ip link add link eth3.q100 name eth3.100 type vlan id 200",
		"ip link add link eth3.q100 name eth3.101 type vlan id 201",
		"ip link add link eth3 name eth3.300 type vlan protocol 802.1ad id 300",
		"ip link set eth3.100 up", "ip link set eth3.101 down", "ip link set eth3.q100 up")
	if strings.Count(strings.Join(cmds, "\n"), "name eth3.q100") != 1 {
		t.Error("the shared outer device is created twice")
	}
	if index(cmds, "ip link add link eth3 name eth3.q100 type vlan id 100") > index(cmds, "ip link add link eth3.q100 name eth3.100 type vlan id 200") {
		t.Error("the inner device comes before its outer device")
	}
	// existing devices: the outer tag protocol changes, so outer and inner are rebuilt
	st := l2State{Links: map[string]l2Link{
		"eth3":      {Kind: "veth"},
		"eth3.q100": {Kind: "vlan", Alias: l2Alias, VLAN: 100, Parent: "eth3", Proto: "802.1Q"},
		"eth3.100":  {Kind: "vlan", Alias: l2Alias, VLAN: 200, Parent: "eth3.q100", Proto: "802.1Q"},
	}}
	cmds = plan(t, "router-id 1.1.1.1\ninterface eth3.100\n encapsulation dot1ad 100 dot1q 200\nend\n", st)
	has(t, cmds, "ip link del eth3.q100", "ip link add link eth3 name eth3.ad100 type vlan protocol 802.1ad id 100",
		"ip link add link eth3.ad100 name eth3.100 type vlan id 200")
	lacks(t, cmds, "ip link del eth3.100") // it went with eth3.q100
	// removing the configuration removes both, inner first or with the outer
	cmds = plan(t, "router-id 1.1.1.1\nend\n", st)
	has(t, cmds, "ip link del eth3.100")
	if i, j := index(cmds, "ip link del eth3.100"), index(cmds, "ip link del eth3.q100"); j >= 0 && j < i {
		t.Errorf("outer removed before inner: %q", cmds)
	}
	// a shut port-channel and switch bridge stay down
	cmds = plan(t, "router-id 1.1.1.1\nport-channel 1\ninterface eth4\n channel-group 1 mode on\ninterface po1\n shutdown\ninterface vlan10\n shutdown\nend\n", l2State{})
	has(t, cmds, "ip link set po1 down", "ip link set vlan10 down")
	lacks(t, cmds, "ip link set po1 up", "ip link set vlan10 up")
}

func TestVPPPortShutdown(t *testing.T) {
	d, f, _ := vppRig(t)
	p := netip.MustParsePrefix
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24")}, Down: true}, "eth2": {Kernel: "NAT", Down: true}})
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	d.sync()
	if f.up[1] || f.up[2] {
		t.Fatalf("shut ports are up: %v", f.up)
	}
	f.take()
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24")}}, "eth2": {Kernel: "NAT", Down: true}})
	// eth1 is up again, and now the table's door to the kernel
	if got := f.take(); len(got) == 0 || got[0] != "admin eth1 up=true" || !slices.Contains(got, "door eth1 169.254.255.254 add=true") || !f.up[1] || f.up[2] {
		t.Errorf("no shutdown: %q up %v", got, f.up)
	}
	// nothing changes: nothing is sent
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("10.1.0.1/24")}}, "eth2": {Kernel: "NAT", Down: true}})
	if got := f.take(); len(got) != 0 {
		t.Errorf("unchanged: %q", got)
	}
	// configuration: the kernel-mode reasons
	c, err := parseIOS("router-id 1.1.1.1\ndataplane vpp\n port eth1 dpdk 0000:00:04.0\n port eth2 dpdk 0000:00:05.0\n!\n" +
		"interface eth1\n ip address 10.1.0.1/24\n ip proxy-arp\n!\ninterface eth2\n ip address 10.2.0.1/24\n shutdown\n!\narp 10.2.0.9 0011.2233.4455 arpa\nend\n")
	if err != nil {
		t.Fatal(err)
	}
	m := vppPortModes(c)
	if m["eth1"] != "ip proxy-arp" || m["eth2"] != "static ARP/ND entry" {
		t.Errorf("modes %v", m)
	}
	if w := vppIfWants(c, func(string) uint32 { return 0 }); !w["eth2"].Down || w["eth1"].Down {
		t.Errorf("wants %+v", w)
	}
	if _, err := parseIOS("router-id 1.1.1.1\ndataplane vpp\n port eth1 dpdk 0000:00:04.0\n!\ninterface eth1\n mac-address 0200.0000.0001\nend\n"); err == nil || !strings.Contains(err.Error(), "VPP") {
		t.Errorf("mac-address on a VPP port: %v", err)
	}
}

// A subinterface made after "mac-address" has the port's new address; one that was there
// before must get it too, and lose it with the port.
func TestSubinterfacesFollowTheMAC(t *testing.T) {
	const own, typed, other = "52:54:00:00:00:01", "02:00:5e:10:00:01", "02:00:5e:10:00:99"
	f := newFakeLinks()
	f.links["eth1.10"] = &linkInfo{index: 10, up: true, mac: own}
	f.links["eth1.20"] = &linkInfo{index: 11, up: true, mac: "02:00:00:00:00:20"} // set by hand
	f.links["eth1.30"] = &linkInfo{index: 12, up: true, mac: own}
	k := newLinkKeeper(f)
	expect := func(what string, macs ...string) {
		t.Helper()
		k.apply()
		for i, n := range []string{"eth1", "eth1.10", "eth1.20", "eth1.30"} {
			if got := f.links[n].mac; got != macs[i] {
				t.Errorf("%s: %s has %s, want %s", what, n, got, macs[i])
			}
		}
	}
	k.set(map[string]linkWant{"eth1": {MAC: typed}, "eth1.30": {MAC: other}}, nil, nil)
	expect("mac-address", typed, typed, "02:00:00:00:00:20", other)
	k.set(map[string]linkWant{}, nil, nil)
	expect("no mac-address", own, own, "02:00:00:00:00:20", own)
}
