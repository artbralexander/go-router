package main

import (
	"io"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const pimGroupsIOS = `hostname r1
router-id 1.1.1.1
ip routing
vrf definition red
!
ip access-list extended REG
 deny ip 10.1.0.66 0.0.0.0 any
 permit ip any 239.0.0.0 0.255.255.255
!
ip access-list standard GRP
 permit 239.1.0.0 0.0.255.255
!
ipv6 access-list REG6
 permit ipv6 2001:db8:1::/64 any
!
ip multicast-routing
ip pim accept-register list REG
ip mroute 10.5.0.0 255.255.0.0 10.1.0.9
ip mroute 0.0.0.0 0.0.0.0 eth1 200
ip igmp limit 1000
ip multicast-routing vrf red
ip mroute vrf red 10.6.0.0 255.255.0.0 10.2.0.9 5
ip igmp vrf red limit 10
ipv6 multicast-routing
ipv6 pim accept-register list REG6
ipv6 mld state-limit 500
!
interface eth0
 ip address 10.1.0.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 ip pim sparse-mode
 ip igmp static-group 239.1.1.1
 ip igmp static-group 232.1.1.1 source 10.9.9.9
 ip igmp join-group 239.1.1.2
 ip igmp access-group GRP
 ip igmp limit 20 except GRP
 ipv6 mld static-group ff1e::1
 ipv6 mld join-group ff3e::1 include 2001:db8::5
 ipv6 mld access-group REG6
 ipv6 mld limit 7
end
`

func TestPIMGroupsRoundTrip(t *testing.T) {
	c, err := parseIOS(pimGroupsIOS)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	again, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !reflect.DeepEqual(c.PIM, again.PIM) || !reflect.DeepEqual(c.PIM6, again.PIM6) || !reflect.DeepEqual(c.VRFs, again.VRFs) {
		t.Errorf("round trip changed the configuration:\n%s", text)
	}
	for _, l := range strings.Split(pimGroupsIOS, "\n") {
		if (strings.Contains(l, "igmp") || strings.Contains(l, "mld") || strings.Contains(l, "mroute") || strings.Contains(l, "accept")) && !strings.Contains(text, l+"\n") {
			t.Errorf("not rendered: %q", l)
		}
	}
	pc, _ := c.pimResolved(c.PIM, false)
	for _, x := range []struct {
		s, g string
		ok   bool
	}{{"10.1.0.5", "239.1.1.1", true}, {"10.1.0.66", "239.1.1.1", false}, {"10.1.0.5", "232.1.1.1", false}} {
		if pc.acceptRegister.permits(ip(x.s), ip(x.g)) != x.ok {
			t.Errorf("register (%s, %s): want %v", x.s, x.g, x.ok)
		}
	}
	if a := pc.Interfaces[0].access; !a.permits(netip.Addr{}, ip("239.1.2.3")) || a.permits(netip.Addr{}, ip("239.2.2.3")) {
		t.Error("access-group")
	}
	// a list with sources says nothing about members that want any source
	src := &mcastList{Rules: []mcastRule{{Deny: true, Src: netip.MustParsePrefix("10.0.0.0/8")}, {}}}
	if !src.permits(netip.Addr{}, ip("239.1.1.1")) || src.permits(ip("10.1.1.1"), ip("239.1.1.1")) {
		t.Error("source lines")
	}
	if c.mcastFilter("NOSUCH", false, false) != nil || !(*mcastList)(nil).permits(ip("10.0.0.1"), ip("239.1.1.1")) {
		t.Error("a list that does not exist permits all, as on IOS")
	}
	for _, bad := range []string{" ip igmp static-group 10.0.0.1", " ip igmp join-group 224.0.0.5", " ip igmp static-group 239.1.1.1 source 239.1.1.2"} {
		if _, err := parseIOS("router-id 1.1.1.1\ninterface eth0\n" + bad + "\nend\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

type countCloser struct{ n *atomic.Int32 }

func (c countCloser) Close() error { c.n.Add(-1); return nil }

func TestPIMStaticAndJoinedGroups(t *testing.T) {
	t.Parallel()
	x := newPIMLine(t, true)
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(x.r2.status().Neighbors) == 2 })
	var joined atomic.Int32
	x.r3.pim.mu.Lock()
	x.r3.pim.joinGroup = func(*ifaceInfo, netip.Addr, netip.Addr) (io.Closer, error) {
		joined.Add(1)
		return countCloser{&joined}, nil
	}
	cfg := *x.r3.pim.cfg
	x.r3.pim.mu.Unlock()
	plain := append([]PIMIfaceConf(nil), cfg.Interfaces...)
	set := func(change func(i *PIMIfaceConf)) {
		t.Helper()
		c := cfg
		c.Interfaces = append([]PIMIfaceConf(nil), plain...)
		change(&c.Interfaces[1])
		if err := x.r3.pim.Reconfigure(&c, ip("3.3.3.3")); err != nil {
			t.Fatal(err)
		}
	}
	const src = "10.1.0.100"
	set(func(i *PIMIfaceConf) {
		i.Static = []PIMMember{{Group: "239.7.7.7"}, {Group: "232.7.7.7", Source: src}}
		i.Join = []PIMMember{{Group: "239.8.8.8"}}
	})
	if joined.Load() != 1 {
		t.Errorf("%d kernel memberships, want 1", joined.Load())
	}
	for _, g := range []string{"239.7.7.7", "232.7.7.7", "239.8.8.8"} {
		x.l.stream("src", src, g)
	}
	waitFor(t, 20*time.Second, "groups on the receiver's link without a host", func() bool {
		return x.l.wire("rcv", src, "239.7.7.7") > 3 && x.l.wire("rcv", src, "232.7.7.7") > 3 && x.l.wire("rcv", src, "239.8.8.8") > 3
	})
	modes := map[string]string{}
	for _, g := range x.r3.status().Groups {
		modes[g.Group] = g.Mode
	}
	if want := map[string]string{"239.7.7.7": "STATIC", "232.7.7.7": "STATIC", "239.8.8.8": "JOINED"}; !reflect.DeepEqual(modes, want) {
		t.Errorf("groups %v", modes)
	}
	set(func(*PIMIfaceConf) {})
	if joined.Load() != 0 {
		t.Error("the router did not leave the joined group")
	}
	waitFor(t, 20*time.Second, "no longer forwarded", func() bool {
		n := x.l.wire("rcv", src, "239.7.7.7") + x.l.wire("rcv", src, "232.7.7.7") + x.l.wire("rcv", src, "239.8.8.8")
		time.Sleep(300 * time.Millisecond)
		return x.l.wire("rcv", src, "239.7.7.7")+x.l.wire("rcv", src, "232.7.7.7")+x.l.wire("rcv", src, "239.8.8.8") == n
	})
}

// admitRig is an instance with one interface that never runs: only the membership table.
func admitRig(t *testing.T, cfg PIMConfig, ic PIMIfaceConf) (*PIM, *pimIface) {
	t.Helper()
	p, err := newPIM(&cfg, ip("1.1.1.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p.log = discardLogger()
	i := &pimIface{cfg: ic, ifc: &ifaceInfo{Name: "eth0", Addr: ip("10.0.0.1")}, igmp: newIGMPIface(ic)}
	p.ifaces = []*pimIface{i}
	return p, i
}

func TestIGMPLimits(t *testing.T) {
	except := &mcastList{Rules: []mcastRule{{Grp: netip.MustParsePrefix("239.9.0.0/16")}}}
	p, i := admitRig(t, PIMConfig{GroupLimit: 6}, PIMIfaceConf{Name: "eth0", GroupLimit: 3, LimitExcept: "X", except: except})
	now := time.Now()
	join := func(g string, typ byte, src ...string) {
		rec := igmpRecord{Type: typ, Group: ip(g)}
		for _, s := range src {
			rec.Sources = append(rec.Sources, ip(s))
		}
		p.igmpRecord(i, rec, ip("10.0.0.5"), now)
	}
	want := func(states int, refused uint64, groups ...string) {
		t.Helper()
		for _, g := range groups {
			if i.igmp.groups[ip(g)] == nil {
				t.Errorf("%s is missing", g)
			}
		}
		if i.states() != states || i.refused != refused || len(i.igmp.groups) != len(groups) {
			t.Errorf("%d states, %d refused, %d groups; want %d, %d, %d", i.states(), i.refused, len(i.igmp.groups), states, refused, len(groups))
		}
	}
	join("239.1.1.1", igmpIsExclude)
	join("232.1.1.1", igmpIsInclude, "10.1.1.1", "10.1.1.2", "10.1.1.3") // room for two of the three
	want(3, 1, "239.1.1.1", "232.1.1.1")
	join("239.1.1.2", igmpToExclude)
	want(3, 2, "239.1.1.1", "232.1.1.1")
	join("239.1.1.1", igmpIsExclude) // a member that is there already stays
	join("232.1.1.1", igmpIsInclude, "10.1.1.1", "10.1.1.2")
	want(3, 2, "239.1.1.1", "232.1.1.1")
	join("239.9.1.1", igmpIsExclude) // does not count
	want(3, 2, "239.1.1.1", "232.1.1.1", "239.9.1.1")
	// the limit of the instance counts every interface
	j := &pimIface{ifc: &ifaceInfo{Name: "eth1"}, igmp: newIGMPIface(PIMIfaceConf{})}
	p.ifaces = append(p.ifaces, j)
	for _, g := range []string{"239.2.1.1", "239.2.1.2", "239.2.1.3", "239.2.1.4"} {
		p.igmpRecord(j, igmpRecord{Type: igmpIsExclude, Group: ip(g)}, ip("10.0.1.5"), now)
	}
	if len(j.igmp.groups) != 3 || j.refused != 1 {
		t.Errorf("%d groups on eth1, %d refused", len(j.igmp.groups), j.refused)
	}
}

func TestIGMPAccessGroup(t *testing.T) {
	list := &mcastList{Rules: []mcastRule{{Deny: true, Src: netip.MustParsePrefix("10.6.0.0/16")}, {Grp: netip.MustParsePrefix("239.1.0.0/16")}}}
	p, i := admitRig(t, PIMConfig{}, PIMIfaceConf{Name: "eth0", AccessGroup: "X", access: list})
	now, from := time.Now(), ip("10.0.0.5")
	p.igmpRecord(i, igmpRecord{Type: igmpIsExclude, Group: ip("239.1.1.1")}, from, now)
	p.igmpRecord(i, igmpRecord{Type: igmpIsExclude, Group: ip("239.2.1.1")}, from, now)
	p.igmpRecord(i, igmpRecord{Type: igmpAllowNew, Group: ip("239.1.1.2"), Sources: []netip.Addr{ip("10.6.0.1"), ip("10.7.0.1")}}, from, now)
	if len(i.igmp.groups) != 2 || !i.localStar(ip("239.1.1.1")) || i.localSource(ip("239.1.1.2"), ip("10.6.0.1")) || !i.localSource(ip("239.1.1.2"), ip("10.7.0.1")) {
		t.Errorf("groups %+v", i.igmp.groups)
	}
	if i.refused != 1 {
		t.Errorf("refused %d", i.refused)
	}
}

func TestPIMAcceptRegister(t *testing.T) {
	t.Parallel()
	x := newPIMLine(t, true)
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(x.r2.status().Neighbors) == 2 })
	const good, bad, g = "10.1.0.100", "10.1.0.66", "239.1.1.1"
	cfg := *x.r2.pim.cfg
	cfg.acceptRegister = &mcastList{Name: "REG", Rules: []mcastRule{{Deny: true, Src: netip.MustParsePrefix(bad + "/32")}, {}}}
	if err := x.r2.pim.Reconfigure(&cfg, ip("2.2.2.2")); err != nil {
		t.Fatal(err)
	}
	x.rcv.join(g, true)
	x.l.stream("src", good, g)
	x.l.stream("src", bad, g)
	waitFor(t, 20*time.Second, "the good source arrives", func() bool { return x.rcv.got(good, g) > 5 })
	waitFor(t, 20*time.Second, "register-stop for the refused source", func() bool {
		x.r1.pim.mu.Lock()
		defer x.r1.pim.mu.Unlock()
		sg := x.r1.pim.sgs[sgKey{ip(bad), ip(g)}]
		return sg != nil && !sg.regStop.IsZero()
	})
	if n := x.rcv.got(bad, g); n != 0 {
		t.Errorf("%d packets of the refused source arrived", n)
	}
	// permitted later: the source gets through when it registers again
	open := cfg
	open.acceptRegister = nil
	if err := x.r2.pim.Reconfigure(&open, ip("2.2.2.2")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "the source arrives once permitted", func() bool { return x.rcv.got(bad, g) > 3 })
}

func TestPIMStaticMroute(t *testing.T) {
	cfg := PIMConfig{Interfaces: []PIMIfaceConf{{Name: "a"}, {Name: "b"}}, Mroutes: []PIMMroute{
		{Prefix: "10.5.0.0/16", NextHop: "10.2.0.9"}, {Prefix: "0.0.0.0/0", Interface: "a", Distance: 200},
		{Prefix: "10.5.5.0/24", NextHop: "10.99.0.1"}, {Prefix: "10.6.0.0/16", NextHop: "10.7.0.1"}}}
	p, err := newPIM(&cfg, ip("1.1.1.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	add := func(name, addr, nbr string, idx int) {
		pfx := netip.MustParsePrefix(addr)
		i := &pimIface{ifc: &ifaceInfo{Name: name, Index: idx, Addr: pfx.Addr()}, nets: []netip.Prefix{pfx.Masked()}, dr: pfx.Addr(),
			nbrs: map[netip.Addr]*pimNbr{ip(nbr): {addr: ip(nbr)}}}
		p.ifaces, p.byName[name] = append(p.ifaces, i), i
	}
	add("a", "10.1.0.1/24", "10.1.0.9", 1)
	add("b", "10.2.0.1/24", "10.2.0.9", 2)
	routes := map[string]Route{
		"10.5.0.0/16": {NextHop: ip("10.1.0.9"), Ifindex: 1, Distance: 110, Metric: 20, Proto: "ospf"},
		"10.7.0.0/16": {NextHop: ip("10.2.0.9"), Ifindex: 2, Distance: 110, Proto: "ospf"},
		"10.8.0.0/16": {NextHop: ip("10.2.0.9"), Ifindex: 2, Distance: 110, Metric: 5, Proto: "ospf"},
	}
	p.lookup = func(a netip.Addr) (Route, bool) {
		for s, r := range routes {
			if r.Prefix = netip.MustParsePrefix(s); r.Prefix.Contains(a) {
				return r, true
			}
		}
		return Route{}, false
	}
	for a, want := range map[string]PIMRPFStatus{
		"10.5.1.1":  {Interface: "b", Neighbor: "10.2.0.9", Route: "10.5.0.0/16", Type: "static mroute"},
		"10.5.5.1":  {Interface: "b", Neighbor: "10.2.0.9", Route: "10.5.0.0/16", Type: "static mroute"}, // the longer one leads nowhere
		"10.6.1.1":  {Interface: "b", Neighbor: "10.2.0.9", Route: "10.6.0.0/16", Type: "static mroute"}, // its neighbor is behind a route
		"10.8.1.1":  {Interface: "b", Neighbor: "10.2.0.9", Route: "10.8.0.0/16", Type: "unicast ospf", Distance: 110, Metric: 5},
		"172.1.1.1": {Interface: "a", Neighbor: "10.1.0.9", Route: "0.0.0.0/0", Type: "static mroute", Distance: 200},
		"10.1.0.77": {Interface: "a", Route: "10.1.0.0/24", Type: "connected"}, // attached sources stay where they are
	} {
		want.Address = a
		if got := p.rpfStatus(ip(a)); got != want {
			t.Errorf("%s: %+v, want %+v", a, got, want)
		}
	}
}

func TestCLIShowRPF(t *testing.T) {
	_, c, out := newFakeRouter(t)
	wantLines(t, cliRun(t, c, out, "show ip rpf 10.5.5.5"), "RPF interface: eth1", "RPF neighbor: 10.1.1.2", "RPF type: static mroute")
	wantLines(t, cliRun(t, c, out, "show ip mroute static"), "10.5.0.0/16", "10.1.1.2", "5")
	wantLines(t, cliRun(t, c, out, "show ipv6 rpf 2001:db8::1"), "failed, no route exists")
}
