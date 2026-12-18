package main

import (
	"errors"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const nat64Base = `router-id 192.0.2.1
interface eth0
 ip address 203.0.113.2/24
 nat64 enable
!
interface lan0
 ipv6 address 2001:db8:1::1/64
 nat64 enable
!
`

const nat64Stmts = `ipv6 access-list LAN6
 deny ipv6 host 2001:db8:1::66 any
 permit ipv6 2001:db8:1::/64 any
!
nat64 prefix stateful 64:ff9b::/96
nat64 v4 pool P64 203.0.113.50 203.0.113.53
nat64 v6v4 list LAN6 interface eth0 overload
nat64 v6v4 static 2001:db8:1::80 203.0.113.80
`

func nat64Config(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return c
}

func nat64Plans(t *testing.T, text string) []nat64Plan {
	t.Helper()
	p, err := planNAT64(nat64Config(t, text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNAT64GrammarRoundTrip(t *testing.T) {
	text := nat64Base + nat64Stmts + `vrf definition red
!
interface eth1
 vrf forwarding red
 ip address 198.51.100.2/24
 nat64 enable
!
interface lan1
 vrf forwarding red
 ipv6 address 2001:db8:2::1/64
 nat64 enable
!
nat64 prefix stateful 2001:db8:64::/96 vrf red
nat64 v6v4 list LAN6 pool P64 vrf red overload
nat64 v6v4 static 2001:db8:2::80 198.51.100.80 vrf red
`
	c := nat64Config(t, text)
	n := c.Firewall.NAT64
	if len(n.Interfaces) != 4 || len(n.Prefixes) != 2 || len(n.Pools) != 1 || len(n.Dynamic) != 2 || len(n.Static) != 2 {
		t.Fatalf("%+v", n)
	}
	if n.Dynamic[1] != (NAT64Dynamic{List: "LAN6", Pool: "P64", VRF: "red"}) || n.Prefixes[1].VRF != "red" || n.Static[1].VRF != "red" {
		t.Fatalf("%+v", n)
	}
	acl := c.Firewall.IPv6AccessLists[0]
	if acl.Name != "LAN6" || !reflect.DeepEqual(acl.Entries, []IPv6ACE{
		{Action: "deny", Source: "2001:db8:1::66/128", Destination: "any", Sequence: 10}, {Action: "permit", Source: "2001:db8:1::/64", Destination: "any", Sequence: 20}}) {
		t.Fatalf("%+v", acl)
	}
	out := renderIOS(c)
	wantLines(t, out, " nat64 enable", "ipv6 access-list LAN6", " deny ipv6 host 2001:db8:1::66 any",
		" permit ipv6 2001:db8:1::/64 any", "nat64 prefix stateful 64:ff9b::/96", "nat64 prefix stateful 2001:db8:64::/96 vrf red",
		"nat64 v4 pool P64 203.0.113.50 203.0.113.53", "nat64 v6v4 list LAN6 interface eth0 overload",
		"nat64 v6v4 list LAN6 pool P64 vrf red overload", "nat64 v6v4 static 2001:db8:1::80 203.0.113.80",
		"nat64 v6v4 static 2001:db8:2::80 198.51.100.80 vrf red")
	d, err := parseIOS(out)
	if err != nil || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("round trip: %v\n%+v\n%+v", err, c.Firewall.NAT64, d.Firewall.NAT64)
	}
}

func TestNAT64ACLDestinations(t *testing.T) {
	c := nat64Config(t, nat64Base+`ipv6 access-list X
 permit ipv6 any 64:ff9b::/120
 permit ipv6 host 2001:db8:1::5 host 64:ff9b::808:808
 deny ipv6 2001:db8::/32 any
!
`)
	e := c.Firewall.IPv6AccessLists[0].Entries
	if e[0].Destination != "64:ff9b::/120" || e[1].Destination != "64:ff9b::808:808/128" || e[2].Action != "deny" {
		t.Fatalf("%+v", e)
	}
	wantLines(t, renderIOS(c), " permit ipv6 host 2001:db8:1::5 host 64:ff9b::808:808")
}

func TestNAT64RepeatedStatementsReplace(t *testing.T) {
	c := nat64Config(t, nat64Base+nat64Stmts+`nat64 prefix stateful 2001:db8:64::/96
nat64 v6v4 list LAN6 pool P64 overload
nat64 v4 pool P64 203.0.113.60 203.0.113.61
nat64 v6v4 static 2001:db8:1::80 203.0.113.81
`)
	n := c.Firewall.NAT64
	if len(n.Prefixes) != 1 || n.Prefixes[0].Prefix != "2001:db8:64::/96" {
		t.Errorf("prefixes %+v", n.Prefixes)
	}
	if len(n.Dynamic) != 1 || n.Dynamic[0].Pool != "P64" {
		t.Errorf("dynamic %+v", n.Dynamic)
	}
	if len(n.Pools) != 1 || n.Pools[0].Start != "203.0.113.60" {
		t.Errorf("pools %+v", n.Pools)
	}
	if len(n.Static) != 1 || n.Static[0].IPv4 != "203.0.113.81" {
		t.Errorf("static %+v", n.Static)
	}
}

func TestNAT64RejectsBadStatements(t *testing.T) {
	for _, bad := range []string{
		"nat64 prefix stateful 64:ff9b::/80",
		"nat64 prefix stateful 64:ff9b::/97",
		"nat64 prefix stateful 64:ff9b::1/96",
		"nat64 prefix stateful 10.0.0.0/8",
		"nat64 v4 pool P 10.0.0.9 10.0.0.1",
		"nat64 v4 pool P 198.18.0.1 198.18.0.9",
		"nat64 v4 pool P 198.17.255.250 198.19.0.1",
		"nat64 v6v4 list L interface eth0",
		"nat64 v6v4 list L overload",
		"nat64 v6v4 static 2001:db8::1 198.18.0.5",
		"nat64 v6v4 static 2001:db8::1 224.0.0.1",
		"nat64 v6v4 static 2001:db8::1 203.0.113.9\nnat64 v6v4 static 2001:db8::2 203.0.113.9",
		"nat64 v6v4 static 10.0.0.1 203.0.113.9",
		"ipv6 access-list L\n permit ipv6 10.0.0.0/8 any",
		"vrf definition red\n!\ninterface eth1\n vrf forwarding red\n!\nnat64 v6v4 list L interface eth1 overload",
		"nat64 v6v4 list L interface eth0 overload\nnat64 v6v4 list M interface eth0 vrf red overload\nnat64 v6v4 list N interface eth0 overload",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// As on IOS, nothing translates until every piece is there.
func TestNAT64InactiveUntilComplete(t *testing.T) {
	for name, text := range map[string]string{
		"enable alone":          nat64Base,
		"no prefix":             nat64Base + "ipv6 access-list L\n permit ipv6 any any\n!\nnat64 v6v4 list L interface eth0 overload\n",
		"no list":               nat64Base + "nat64 prefix stateful 64:ff9b::/96\nnat64 v6v4 list L interface eth0 overload\n",
		"no pool":               nat64Base + "ipv6 access-list L\n permit ipv6 any any\n!\nnat64 prefix stateful 64:ff9b::/96\nnat64 v6v4 list L pool NONE overload\n",
		"interface not enabled": "router-id 192.0.2.1\ninterface lan0\n nat64 enable\n!\nipv6 access-list L\n permit ipv6 any any\n!\nnat64 prefix stateful 64:ff9b::/96\nnat64 v6v4 list L interface eth0 overload\n",
		"nothing enabled":       "router-id 192.0.2.1\nnat64 prefix stateful 64:ff9b::/96\nnat64 v6v4 static 2001:db8::1 203.0.113.9\n",
		"vrf not defined":       nat64Base + "nat64 prefix stateful 64:ff9b::/96\nnat64 v6v4 static 2001:db8::1 203.0.113.9 vrf nope\n",
	} {
		if p := nat64Plans(t, text); len(p) != 0 {
			t.Errorf("%s: %+v", name, p)
		}
		s, err := compileRouterFirewall(nat64Config(t, text))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(s, "nat64") {
			t.Errorf("%s: ruleset mentions nat64:\n%s", name, s)
		}
	}
}

func TestNAT64Plan(t *testing.T) {
	p := nat64Plans(t, nat64Base+nat64Stmts)
	if len(p) != 1 {
		t.Fatalf("%+v", p)
	}
	q := p[0]
	if q.VRF != "" || q.Device != "nat64" || q.Prefix != nat64WKP || !q.Dynamic || q.Outside != "eth0" || q.List != "LAN6" ||
		!slices.Equal(q.Enabled, []string{"eth0", "lan0"}) || len(q.ACL) != 2 || len(q.Static) != 1 {
		t.Fatalf("%+v", q)
	}
	if r := q.v4Routes(); len(r) != 2 || r[0] != nat64Range || r[1] != netip.MustParsePrefix("203.0.113.80/32") {
		t.Errorf("routes %v", r)
	}
	s := q.snap()
	if !s.permits(netip.MustParseAddr("2001:db8:1::5"), srv6) || s.permits(netip.MustParseAddr("2001:db8:1::66"), srv6) {
		t.Error("access list not applied")
	}
}

func TestNAT64PlanVRFs(t *testing.T) {
	text := nat64Base + `ipv6 access-list L
 permit ipv6 any any
!
vrf definition red
!
vrf definition customer-abc
!
interface eth1
 vrf forwarding red
 ip address 198.51.100.2/24
 nat64 enable
!
interface eth2
 vrf forwarding customer-abc
 nat64 enable
!
nat64 prefix stateful 64:ff9b::/96
nat64 prefix stateful 2001:db8:64::/96 vrf red
nat64 v6v4 list L interface eth0 overload
nat64 v6v4 list L interface eth1 vrf red overload
nat64 v6v4 static 2001:db8:3::1 192.0.2.99 vrf customer-abc
`
	p := nat64Plans(t, text)
	if len(p) != 3 {
		t.Fatalf("%+v", p)
	}
	byVRF := map[string]nat64Plan{}
	for _, x := range p {
		byVRF[x.VRF] = x
	}
	if byVRF["red"].Prefix != netip.MustParsePrefix("2001:db8:64::/96") || byVRF["red"].Device != "nat64-red" ||
		!slices.Equal(byVRF["red"].Enabled, []string{"eth1"}) {
		t.Errorf("red %+v", byVRF["red"])
	}
	long := byVRF["customer-abc"]
	if long.Prefix != nat64WKP || len(long.Device) > 15 || !strings.HasPrefix(long.Device, "nat64-") || long.Dynamic {
		t.Errorf("long %+v", long)
	}
	if !slices.Equal(byVRF[""].Enabled, []string{"eth0", "lan0"}) {
		t.Errorf("default %+v", byVRF[""])
	}
	s, err := compileRouterFirewall(nat64Config(t, text))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`oifname "nat64" meta nfproto ipv6 iifname { "eth0", "lan0" } counter accept comment "nat64"`,
		`oifname "nat64-red" meta nfproto ipv6 meta sdifname { "eth1" } counter accept comment "nat64"`,
		`meta sdifname "nat64-red" counter accept comment "nat64"`,
		`iifname "nat64" counter accept comment "nat64"`,
		`oifname "nat64-red" ct state new counter drop comment "nat64"`,
		`ip saddr 198.18.0.0/16 oifname "eth0" counter masquerade comment "nat64"`,
		`ip saddr 198.18.0.0/16 oifname "eth1" counter masquerade comment "nat64"`,
		`ip daddr { 192.0.2.99 } counter accept comment "nat64 static"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n%s", want, s)
		}
	}
}

func TestNAT64PoolRuleAndProxyARP(t *testing.T) {
	text := nat64Base + `ipv6 access-list L
 permit ipv6 any any
!
nat64 prefix stateful 64:ff9b::/96
nat64 v4 pool P 203.0.113.50 203.0.113.51
nat64 v6v4 list L pool P overload
nat64 v6v4 static 2001:db8:1::80 203.0.113.80
nat64 v6v4 static 2001:db8:1::81 192.0.2.81
`
	c := nat64Config(t, text)
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, `ip saddr 198.18.0.0/16 oifname { "eth0", "lan0" } counter snat to 203.0.113.50-203.0.113.51 comment "nat64"`) {
		t.Errorf("pool rule missing\n%s", s)
	}
	g := natGlobals(c)
	for _, a := range []string{"203.0.113.50", "203.0.113.51", "203.0.113.80"} {
		if _, ok := g[a+" eth0"]; !ok {
			t.Errorf("no proxy ARP for %s on eth0: %v", a, g)
		}
	}
	if _, ok := g["192.0.2.81 eth0"]; ok {
		t.Error("proxy ARP for an address outside the interface's subnet")
	}
	for k := range g {
		if strings.HasSuffix(k, " lan0") {
			t.Errorf("proxy ARP on an IPv6-only interface: %s", k)
		}
	}
}

// A static NAT64 address is routed into the NAT64 device. Proxy ARP for it must not
// add the NAT dummy host route, which would replace that route; pool addresses
// still get one. A dummy route left from an earlier configuration is removed.
func TestNAT64ProxyARPLeavesStaticRoutesAlone(t *testing.T) {
	c := nat64Config(t, nat64Base+`ipv6 access-list L
 permit ipv6 any any
!
nat64 prefix stateful 64:ff9b::/96
nat64 v4 pool P 203.0.113.50 203.0.113.50
nat64 v6v4 list L pool P overload
nat64 v6v4 static 2001:db8:1::80 203.0.113.80
`)
	var cmds []string
	oldIP, oldARP, oldRoutes := runIP, proxyARP, natRoutes
	t.Cleanup(func() { runIP, proxyARP, natRoutes = oldIP, oldARP, oldRoutes })
	proxyARP = map[string]string{}
	natRoutes = map[natHostRoute]bool{{"203.0.113.80", ""}: true} // from before
	runIP = func(args ...string) error { cmds = append(cmds, strings.Join(args, " ")); return nil }
	syncProxyARP(c)
	for _, want := range []string{
		"route replace 203.0.113.50/32 dev bgprouter-nat",
		"neigh replace proxy 203.0.113.50 dev eth0",
		"neigh replace proxy 203.0.113.80 dev eth0",
		"route del 203.0.113.80/32 dev bgprouter-nat",
	} {
		if !slices.Contains(cmds, want) {
			t.Errorf("missing %q in %q", want, cmds)
		}
	}
	if slices.Contains(cmds, "route replace 203.0.113.80/32 dev bgprouter-nat") {
		t.Errorf("dummy route for a static NAT64 address: %q", cmds)
	}
	if natRoutes[natHostRoute{"203.0.113.80", ""}] {
		t.Error("stale dummy route still tracked")
	}
}

func TestNAT64InternalRangeOverlap(t *testing.T) {
	text := "router-id 192.0.2.1\ninterface eth0\n ip address 198.18.5.1/24\n nat64 enable\n!\nnat64 prefix stateful 64:ff9b::/96\nnat64 v6v4 static 2001:db8::1 203.0.113.9\n"
	if _, err := parseIOS(text); err == nil || !strings.Contains(err.Error(), "internal range") {
		t.Errorf("err = %v", err)
	}
}

func TestNAT64DeviceNames(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range []string{"", "red", "blue", "123456789", "1234567890", "customer-a-long", "customer-b-long"} {
		d := nat64Device(v)
		if len(d) > 15 || seen[d] || validIfname(d) != nil {
			t.Errorf("vrf %q: device %q", v, d)
		}
		seen[d] = true
	}
	if nat64Device("red") != "nat64-red" || nat64Device("") != "nat64" {
		t.Error("short names changed")
	}
}

func TestNAT64ConfigureTerminal(t *testing.T) {
	oldNft, oldIP, oldSync := runNft, runIP, nat64Sync
	runNft = func(string) error { return nil }
	runIP = func(...string) error { return nil }
	nat64Sync = func([]nat64Plan) error { return nil }
	t.Cleanup(func() { runNft, runIP, nat64Sync = oldNft, oldIP, oldSync })
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	e.mustApply(t, "interface eth0", "nat64 enable", "exit",
		"ipv6 access-list L6", "permit ipv6 2001:db8::/32 any", "exit",
		"nat64 prefix stateful 64:ff9b::/96",
		"nat64 v6v4 list L6 interface eth0 overload", "end")
	c, err := parseIOS(e.r.runningIOS())
	if err != nil {
		t.Fatal(err)
	}
	n := c.Firewall.NAT64
	if len(n.Interfaces) != 1 || len(n.Dynamic) != 1 || len(c.Firewall.IPv6AccessLists) != 1 {
		t.Fatalf("%+v", n)
	}
	e.mustApply(t, "no nat64 v6v4 list L6 interface eth0 overload", "no nat64 prefix stateful 64:ff9b::/96",
		"no ipv6 access-list L6", "interface eth0", "no nat64 enable", "end")
	if got := e.r.runningIOS(); strings.Contains(got, "nat64") || strings.Contains(got, "access-list") {
		t.Fatalf("left over: %s", got)
	}
}

// ---------------------------------------------------------------------------
// runtime, with a fake TUN device, fake ip(8) and a fake fast path

type fakeTUN struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{in: make(chan []byte, 16), out: make(chan []byte, 16), closed: make(chan struct{})}
}

func (f *fakeTUN) Read(b []byte) (int, error) {
	select {
	case p := <-f.in:
		return copy(b, p), nil
	case <-f.closed:
		return 0, io.EOF
	}
}

func (f *fakeTUN) Write(b []byte) (int, error) {
	f.out <- append([]byte(nil), b...)
	return len(b), nil
}

func (f *fakeTUN) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

type fakeFast struct {
	mu     sync.Mutex
	binds  map[netip.Addr]netip.Addr
	loads  int
	closed bool
}

func (f *fakeFast) load(*nat64Plan) error { f.mu.Lock(); f.loads++; f.mu.Unlock(); return nil }
func (f *fakeFast) bind(v6, v4 netip.Addr) {
	f.mu.Lock()
	f.binds[v6] = v4
	f.mu.Unlock()
}
func (f *fakeFast) unbind(v6, _ netip.Addr)           { f.mu.Lock(); delete(f.binds, v6); f.mu.Unlock() }
func (f *fakeFast) used(netip.Addr, netip.Addr) int64 { return 0 }
func (f *fakeFast) counters() (uint64, uint64)        { return 7, 9 }
func (f *fakeFast) close()                            { f.closed = true }

type nat64Fakes struct {
	tuns map[string]*fakeTUN
	fast map[string]*fakeFast
	ip   [][]string
	mu   sync.Mutex
}

func withNAT64Fakes(t *testing.T, fastErr error) *nat64Fakes {
	f := &nat64Fakes{tuns: map[string]*fakeTUN{}, fast: map[string]*fakeFast{}}
	oldTUN, oldFast, oldIP := openTUN, newFastPath, runIP
	openTUN = func(name string) (io.ReadWriteCloser, error) {
		d := newFakeTUN()
		f.tuns[name] = d
		return d, nil
	}
	newFastPath = func(p *nat64Plan) (nat64Fast, error) {
		if fastErr != nil {
			return nil, fastErr
		}
		x := &fakeFast{binds: map[netip.Addr]netip.Addr{}}
		f.fast[p.Device] = x
		return x, nil
	}
	runIP = func(a ...string) error {
		f.mu.Lock()
		f.ip = append(f.ip, a)
		f.mu.Unlock()
		return nil
	}
	t.Cleanup(func() {
		syncNAT64(nil)
		openTUN, newFastPath, runIP = oldTUN, oldFast, oldIP
	})
	return f
}

func (f *nat64Fakes) ran(args string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.ip {
		if strings.Join(a, " ") == args {
			return true
		}
	}
	return false
}

func (f *nat64Fakes) reset() { f.mu.Lock(); f.ip = nil; f.mu.Unlock() }

func TestNAT64RuntimeSync(t *testing.T) {
	f := withNAT64Fakes(t, nil)
	text := nat64Base + nat64Stmts + "vrf definition red\n!\ninterface eth1\n vrf forwarding red\n nat64 enable\n!\nnat64 v6v4 static 2001:db8:9::1 192.0.2.9 vrf red\n"
	if err := syncNAT64(nat64Plans(t, text)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"link set dev nat64 mtu 1500", "link set dev nat64 nomaster", "link set dev nat64 up",
		"-6 route replace 64:ff9b::/96 dev nat64",
		"-4 route replace 198.18.0.0/16 dev nat64 mtu 1472",
		"-4 route replace 203.0.113.80/32 dev nat64 mtu 1472",
		"link set dev nat64-red vrf red",
		"-6 route replace 64:ff9b::/96 dev nat64-red vrf red",
		"-4 route replace 198.18.0.0/16 dev nat64-red mtu 1472 vrf red",
		"-4 route replace 192.0.2.9/32 dev nat64-red mtu 1472 vrf red",
	} {
		if !f.ran(want) {
			t.Errorf("did not run ip %s\n%v", want, f.ip)
		}
	}
	if f.fast["nat64"].binds[netip.MustParseAddr("2001:db8:1::80")] != netip.MustParseAddr("203.0.113.80") {
		t.Error("static mapping not given to the fast path")
	}

	// packets read from the device are translated and written back
	f.tuns["nat64"].in <- udp6(netip.MustParseAddr("2001:db8:1::5"), srv6, 10)
	var got []byte
	select {
	case got = <-f.tuns["nat64"].out:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing written back")
	}
	r := checkPacket(t, got)
	if r.v6 || r.dst != srv4 || !nat64Range.Contains(r.src) {
		t.Fatalf("%+v", r)
	}
	if f.fast["nat64"].binds[netip.MustParseAddr("2001:db8:1::5")] != r.src {
		t.Error("new binding not given to the fast path")
	}
	// a denied host gets nothing
	f.tuns["nat64"].in <- udp6(netip.MustParseAddr("2001:db8:1::66"), srv6, 10)
	f.tuns["nat64"].in <- udp4(srv4, r.src, 10)
	select {
	case got = <-f.tuns["nat64"].out:
	case <-time.After(5 * time.Second):
		t.Fatal("reply not translated")
	}
	if b := checkPacket(t, got); b.dst != netip.MustParseAddr("2001:db8:1::5") {
		t.Fatalf("reply to %s", b.dst)
	}

	st := nat64Status()
	if len(st) != 2 || st[0].VRF != "" || st[0].FastPath != "ebpf" || st[0].Outside != "interface eth0" || st[0].List != "LAN6" {
		t.Fatalf("%+v", st)
	}
	if len(st[0].Bindings) != 2 || !st[0].Bindings[0].Static || st[0].Counters["denied"] != 1 || st[0].Counters["fast_ipv6_to_ipv4"] != 7 {
		t.Fatalf("%+v", st[0])
	}

	// a change keeps the device, its bindings and its fast path; routes that go are removed
	f.reset()
	text2 := strings.Replace(text, "nat64 v6v4 static 2001:db8:1::80 203.0.113.80\n", "", 1)
	if err := syncNAT64(nat64Plans(t, text2)); err != nil {
		t.Fatal(err)
	}
	if !f.ran("-4 route del 203.0.113.80/32 dev nat64") {
		t.Errorf("static route not removed: %v", f.ip)
	}
	if _, ok := f.fast["nat64"].binds[netip.MustParseAddr("2001:db8:1::80")]; ok {
		t.Error("removed static mapping still in the fast path")
	}
	if nat64Status()[0].Bindings[0].IPv6 != "2001:db8:1::5" {
		t.Error("binding lost across a change")
	}
	if f.fast["nat64"].loads != 1 {
		t.Errorf("fast path loaded %d times, want once more", f.fast["nat64"].loads)
	}

	// removing the VRF's statements stops its device
	text3 := strings.Replace(text2, "nat64 v6v4 static 2001:db8:9::1 192.0.2.9 vrf red\n", "", 1)
	if err := syncNAT64(nat64Plans(t, text3)); err != nil {
		t.Fatal(err)
	}
	if len(nat64Status()) != 1 || !f.fast["nat64-red"].closed {
		t.Error("red's device not stopped")
	}
	select {
	case <-f.tuns["nat64-red"].closed:
	default:
		t.Error("red's TUN not closed")
	}
	if err := syncNAT64(nil); err != nil || len(nat64Status()) != 0 {
		t.Error("not everything stopped")
	}
}

func TestNAT64RuntimeWithoutFastPath(t *testing.T) {
	withNAT64Fakes(t, errors.New("operation not permitted"))
	if err := syncNAT64(nat64Plans(t, nat64Base+nat64Stmts)); err != nil {
		t.Fatal(err)
	}
	st := nat64Status()
	if len(st) != 1 || st[0].FastPath != "none: operation not permitted" {
		t.Fatalf("%+v", st)
	}
	if _, ok := st[0].Counters["fast_ipv6_to_ipv4"]; ok {
		t.Error("fast path counters without a fast path")
	}
}

func TestNAT64SyncFirewallStopsWithoutFirewall(t *testing.T) {
	f := withNAT64Fakes(t, nil)
	oldNft := runNft
	runNft = func(string) error { return nil }
	t.Cleanup(func() { runNft = oldNft })
	if err := syncFirewall(nat64Config(t, nat64Base+nat64Stmts)); err != nil {
		t.Fatal(err)
	}
	if len(nat64Status()) != 1 {
		t.Fatal("not started")
	}
	if err := syncFirewall(&Config{}); err != nil {
		t.Fatal(err)
	}
	if len(nat64Status()) != 0 {
		t.Fatal("still running without a firewall section")
	}
	_ = f
}

func TestCLIShowNAT64(t *testing.T) {
	st := []NAT64Status{{VRF: "", Device: "nat64", Prefix: "64:ff9b::/96", List: "LAN6", Outside: "interface eth0", Range: "198.18.0.0/16",
		FastPath: "ebpf", Bindings: []NAT64Binding{{IPv6: "2001:db8:1::80", IPv4: "203.0.113.80", Static: true},
			{IPv6: "2001:db8:1::5", IPv4: "198.18.0.2", Age: 125, Idle: 3}},
		Counters: map[string]uint64{"ipv6_in": 10, "ipv4_out": 9, "ipv4_in": 8, "ipv6_out": 8, "dropped": 1, "denied": 1,
			"fast_ipv6_to_ipv4": 500, "fast_ipv4_to_ipv6": 700}},
		{VRF: "red", Device: "nat64-red", Prefix: "2001:db8:64::/96", Range: "198.18.0.0/16", FastPath: "none: operation not permitted",
			Counters: map[string]uint64{}}}
	c, out := newStatusCLI(t, map[string]any{"/api/nat64": st})
	cliRun(t, c, out, "show nat64 translations")
	wantLines(t, out.String(), "VRF      IPv6 host       IPv4 address  Type     Age   Idle",
		"default  2001:db8:1::80  203.0.113.80  static   -     -",
		"default  2001:db8:1::5   198.18.0.2    dynamic  2m5s  3s")
	out.Reset()
	cliRun(t, c, out, "show nat64 statistics")
	wantLines(t, out.String(), "VRF default, device nat64", "  Prefix 64:ff9b::/96, internal range 198.18.0.0/16",
		"  Access list LAN6, overload to interface eth0", "  Kernel fast path: ebpf", "  Bindings: 1 dynamic, 1 static",
		"  User space: IPv6->IPv4 9 of 10, IPv4->IPv6 8 of 8", "  Kernel:     IPv6->IPv4 500, IPv4->IPv6 700",
		"  Dropped 1: access list 1, no binding 0, range exhausted 0",
		"VRF red, device nat64-red", "  Overload: none (static mappings only)", "  Kernel fast path: none: operation not permitted")
	c, out = newStatusCLI(t, map[string]any{"/api/nat64": []NAT64Status{}})
	cliRun(t, c, out, "show nat64 statistics")
	wantLines(t, out.String(), "NAT64 is not translating (no complete nat64 configuration)")
}

// A missing TUN device (the VM image loads no tun module at boot) loads the module and
// tries again; other errors are returned at once.
func TestOpenWithModule(t *testing.T) {
	for _, tc := range []struct {
		first     error
		loads, fd int
	}{
		{syscall.ENOENT, 1, 7},
		{syscall.ENODEV, 1, 7},
		{syscall.EACCES, 0, -1},
		{nil, 0, 7},
	} {
		tries, loads := 0, 0
		fd, err := openWithModule(func() (int, error) {
			tries++
			if tries == 1 && tc.first != nil {
				return -1, tc.first
			}
			return 7, nil
		}, func() { loads++ })
		if loads != tc.loads || fd != tc.fd || (tc.fd == -1) != (err != nil) {
			t.Errorf("%v: fd %d err %v loads %d", tc.first, fd, err, loads)
		}
	}
}
