package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSixRDPrefixes(t *testing.T) {
	a := netip.MustParseAddr
	for _, c := range []struct {
		prefix string
		common int
		v4     string
		want   string
	}{
		{"2001:db8::/32", 0, "192.0.2.1", "2001:db8:c000:201::/64"},
		{"2001:db8::/32", 8, "10.100.100.1", "2001:db8:6464:100::/56"}, // RFC 5969 section 4
		{"2001:b000::/32", 16, "10.1.1.1", "2001:b000:101::/48"},       // Cisco's guide
		{"2001:db8::/28", 32, "10.1.1.1", "2001:db8::/28"},
	} {
		p := sixrdParams{Prefix: pfxOf(c.prefix).Masked(), V4Len: c.common}
		if err := p.check(); err != nil {
			t.Fatal(err)
		}
		got := p.delegated(a(c.v4))
		if got != pfxOf(c.want).Masked() {
			t.Errorf("%s in %s: %s, want %s", c.v4, c.prefix, got, c.want)
		}
		if v4, ok := p.embedded(got.Addr(), a(c.v4)); !ok || v4 != a(c.v4) {
			t.Errorf("%s: %s back", got, v4)
		}
	}
	p := sixrdParams{Prefix: pfxOf("2001:db8::/40")}
	if p.check() == nil {
		t.Error("a delegated prefix longer than /64")
	}
}

func opt212(v4len, plen byte, prefix string, brs ...string) []byte {
	b := append([]byte{v4len, plen}, netip.MustParseAddr(prefix).AsSlice()...)
	for _, r := range brs {
		b = append(b, netip.MustParseAddr(r).AsSlice()...)
	}
	return b
}

func TestSixRDOption(t *testing.T) {
	p, err := parse6RDOption(opt212(8, 32, "2001:db8::", "10.0.0.1", "10.0.0.2"))
	if err != nil || p.V4Len != 8 || p.Prefix != pfxOf("2001:db8::/32") || len(p.BRs) != 2 {
		t.Fatalf("%+v %v", p, err)
	}
	for name, b := range map[string][]byte{
		"empty": nil, "no relay": opt212(8, 32, "2001:db8::"), "half a relay": opt212(8, 32, "2001:db8::", "10.0.0.1")[:21],
		"too long": opt212(0, 40, "2001:db8::", "10.0.0.1"), "multicast": opt212(8, 32, "ff00::", "10.0.0.1"),
		"relay 0": opt212(8, 32, "2001:db8::", "0.0.0.0"), "mask": opt212(33, 32, "2001:db8::", "10.0.0.1"), "loopback": opt212(8, 32, "2001:db8::", "127.0.0.1"),
	} {
		if p, err := parse6RDOption(b); err == nil {
			t.Errorf("%s: accepted as %+v", name, p)
		}
	}
}

const sixrdIOS = `router-id 192.0.2.1
ipv6 general-prefix ISP 6rd Tunnel1
!
interface eth0
 ip address 10.100.100.1 255.255.255.0
!
interface eth1
 ipv6 address ISP ::1:0:0:0:1/64
!
interface Tunnel1
 tunnel mode ipv6ip 6rd
 tunnel source eth0
 tunnel 6rd prefix 2001:db8::/32
 tunnel 6rd ipv4 prefix-len 8
 tunnel 6rd br 10.0.0.1
!
interface Tunnel2
 tunnel mode ipv6ip 6rd
 tunnel source eth0
 tunnel 6rd dhcp
!
`

func TestSixRDConfigRoundTrip(t *testing.T) {
	c := mustIOS(t, sixrdIOS)
	text := renderIOS(c)
	for _, l := range strings.Split(sixrdIOS, "\n") {
		if l != "!" && !strings.Contains(text, l+"\n") {
			t.Errorf("line lost: %q in\n%s", l, text)
		}
	}
	if again := renderIOS(mustIOS(t, text)); again != text {
		t.Error("not stable")
	}
	// as IOS writes them
	c = mustIOS(t, strings.NewReplacer("::1:0:0:0:1/64", "0:0:0:1::1/64", "prefix-len 8", "prefix-len 8 suffix-len 0").Replace(sixrdIOS))
	if renderIOS(c) != text {
		t.Error("the IOS spelling differs")
	}
	got := c.generalAddrs(linuxName("Tunnel1"), pfxOf("2001:db8:6464:100::/56"))
	if len(got) != 1 || !got[sixrdLAN{"eth1", pfxOf("2001:db8:6464:101::1/64")}] {
		t.Errorf("%v", got)
	}
	base := "router-id 192.0.2.1\ninterface Tunnel1\n tunnel mode ipv6ip 6rd\n"
	for lines, want := range map[string]string{
		"": "needs a tunnel source",
		" tunnel source eth0\n tunnel destination 10.0.0.1\n":               "no tunnel destination",
		" tunnel source eth0\n ip address 10.0.0.1 255.255.255.0\n":         "carries IPv6 only",
		" tunnel source eth0\n tunnel 6rd ipv4 prefix-len 8 suffix-len 8\n": "only 0 is possible",
		" tunnel source eth0\n tunnel 6rd br 224.0.0.1\n":                   "unicast",
		" tunnel source eth0\n tunnel 6rd dhcp\n tunnel 6rd br 10.0.0.1\n":  "takes the place",
	} {
		if _, err := parseIOS(base + lines + "!\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", lines, err, want)
		}
	}
}

func TestSixRDFollowsTheAddress(t *testing.T) {
	g := GREConfig{Mode: mode6RD, Source: "eth0", SixRD: &SixRDTunnel{Prefix: "2001:db8::/32", V4Len: 8, BR: "10.0.0.1"}}
	r := newV6AccRig(t, g)
	c := mustIOS(t, sixrdIOS)
	lans := map[string]time.Duration{}
	r.env.general = func(_ string, p netip.Prefix) map[sixrdLAN]bool { return c.generalAddrs(linuxName("Tunnel1"), p) }
	r.env.number = func(iface string, a netip.Prefix, valid, _ time.Duration) error {
		if lans[iface+" "+a.String()] = valid; valid == 0 {
			delete(lans, iface+" "+a.String())
		}
		return nil
	}
	r.check(t, "no address", "no IPv4 address yet")
	addr := func(s string) {
		u := r.k.ups["eth0"]
		u.Addrs4 = []netip.Addr{netip.MustParseAddr(s)}
		r.k.ups["eth0"] = u
	}
	addr("10.100.100.1")
	r.check(t, "addressed", "")
	r.k.ran(t, "type sit local 10.100.100.1 6rd-prefix 2001:db8::/32 6rd-relay_prefix 10.0.0.0/8")
	if e, ok := r.fib.routes[pfxOf("2001:db8:6464:100::/56")]; !ok || e.Type != "unreachable" || r.fib.routes[pfxOf("2001:db8::/32")].Ifindex != 9 || len(r.fib.routes) != 2 {
		t.Errorf("routes %v", r.fib.routes)
	}
	if _, ok := lans["eth1 2001:db8:6464:101::1/64"]; !ok || len(lans) != 1 || r.st.MTU != 1480 {
		t.Errorf("LANs %v, %+v", lans, r.st)
	}
	r.check(t, "nothing new", "")
	if len(r.k.cmds) != 0 {
		t.Errorf("commands without a change: %q", r.k.cmds)
	}
	addr("10.100.101.1")
	r.check(t, "a new address", "")
	if _, ok := lans["eth1 2001:db8:6465:101::1/64"]; !ok || len(lans) != 1 {
		t.Errorf("LANs %v", lans)
	}
	r.k.nfts = nil
	g.SixRD.FromLease, g.SixRD.Prefix, g.SixRD.BR, g.SixRD.V4Len = true, "", "", 0
	r.check(t, "from DHCP", "6rd option (212)")
	if len(lans) != 0 || len(r.fib.routes) != 0 {
		t.Errorf("left: %v %v", lans, r.fib.routes)
	}
	r.k.ran(t, "delete table ip bgprouter_6rd_Tunnel1")
	r.opt = opt212(8, 32, "2001:db8:100::", "10.0.0.9")
	r.check(t, "option", "")
	if r.st.LearnedFrom != "DHCP" || r.st.Remote != "10.0.0.9" {
		t.Errorf("%+v", r.st)
	}
	r.undo6RD()
}

// The kernel finds another customer by itself and the relay by the route's next hop.
func TestSixRDRoutes(t *testing.T) {
	a := netip.MustParseAddr
	var tab sixrdTable
	p := sixrdPlan{P: sixrdParams{Prefix: pfxOf("2001:db8::/32"), V4Len: 8, BRs: []netip.Addr{a("10.0.0.1")}}, Own: a("10.100.100.1")}
	tab.set(9, &p)
	for _, c := range []struct {
		r    Route
		want string // next hop, "" is unchanged
	}{
		{Route{Prefix: pfxOf("::/0"), Ifindex: 9}, "::10.0.0.1"},
		{Route{Prefix: pfxOf("::/0"), Ifindex: 9, NextHop: a("2001:db8:0:100::1")}, "::10.0.0.1"},
		{Route{Prefix: pfxOf("2001:db8:9999::/48"), Ifindex: 9, NextHop: a("2001:db8:203:400::1")}, ""},
		{Route{Prefix: pfxOf("3fff:1::/48"), Ifindex: 9, NextHop: a("2001:db8:203:400::1")}, "::10.2.3.4"},
		{Route{Prefix: pfxOf("2001:db8::/32"), Ifindex: 9}, ""},
		{Route{Prefix: pfxOf("::/0"), Ifindex: 8}, ""},
		{Route{Prefix: pfxOf("0.0.0.0/0"), Ifindex: 9}, ""},
	} {
		got := tab.route(&c.r)
		if want := c.want; want == "" {
			if got != &c.r {
				t.Errorf("%v via %v: changed to %v", c.r.Prefix, c.r.NextHop, got.NextHop)
			}
		} else if got.NextHop != a(want) || !got.Onlink || c.r.Onlink {
			t.Errorf("%v via %v: %v, want %s", c.r.Prefix, c.r.NextHop, got.NextHop, want)
		}
	}
	two := Route{Prefix: pfxOf("::/0"), Ifindex: 9, Alt: []PathNH{{Ifindex: 8, Addr: a("fe80::1")}, {Ifindex: 9}}}
	if got := tab.route(&two); got.NextHop != a("::10.0.0.1") || got.Alt[0].Addr != a("fe80::1") || got.Alt[1].Addr != a("::10.0.0.1") || two.Alt[1].Addr.IsValid() {
		t.Errorf("%+v", got)
	}
	tab.set(9, nil)
	if r := (Route{Prefix: pfxOf("::/0"), Ifindex: 9}); tab.route(&r) != &r {
		t.Error("after the tunnel is gone")
	}
}

func TestSixRDGuard(t *testing.T) {
	p := sixrdPlan{P: sixrdParams{Prefix: pfxOf("2001:db8::/32"), V4Len: 8, BRs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}, Own: netip.MustParseAddr("10.100.100.1")}
	want := "ip daddr 10.100.100.1 ip protocol 41 ip saddr != { 10.0.0.1 } @th,64,64 & 0xffffffff00000000 != 0x20010db800000000 counter drop"
	if s := p.guard("Tunnel1"); !strings.Contains(s, want) {
		t.Errorf("no %q in\n%s", want, s)
	}
	c := mustIOS(t, sixrdIOS+"firewall\n input-policy drop\n!\n")
	s, err := compileRouterFirewall(c)
	if err != nil || !strings.Contains(s, `iifname { "eth0" } meta nfproto ipv4 meta l4proto 41`) {
		t.Errorf("%v in\n%s", err, s)
	}
}

func TestCleanAccessTables(t *testing.T) {
	var ran []string
	cleanAccessTables(func(a ...string) ([]byte, error) {
		ran = append(ran, strings.Join(a, " "))
		return []byte("table ip filter\ntable ip bgprouter_map_Tunnel1\ntable ip bgprouter_nat\ntable ip bgprouter_6rd_Tunnel2\n"), nil
	})
	if !slices.Equal(ran, []string{"nft list tables ip", "nft delete table ip bgprouter_map_Tunnel1", "nft delete table ip bgprouter_6rd_Tunnel2"}) {
		t.Errorf("%q", ran)
	}
}
