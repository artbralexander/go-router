package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const accessIOS = `router-id 192.0.2.1
interface eth0
 ipv6 address 2001:db8:7::2/64
!
interface lan0
 ip address 192.168.1.1 255.255.255.0
!
interface Tunnel1
 ip address 192.0.0.1 255.255.255.255
 tunnel mode nat64 clat
 tunnel source eth0
 tunnel nat64 prefix 2001:db8:64::/96
 tunnel clat source 2001:db8:1:f:64:464::/96
!
interface Tunnel2
 ip address 192.0.0.2 255.255.255.248
 tunnel mode ds-lite
 tunnel source eth0
 tunnel destination aftr.example.net
 tunnel mtu 1460
!
interface Tunnel3
 tunnel mode nat64 clat
 tunnel source eth0
 tunnel clat source dhcp-pd subnet-id 15
!
interface Tunnel4
 tunnel mode ds-lite
 tunnel source eth0
 tunnel destination dhcp
!
interface Tunnel5
 ip address 192.0.0.5 255.255.255.255
 tunnel mode nat64 clat
 tunnel source eth0
 tunnel clat source autoconfig
!
interface Tunnel6
 tunnel mode ds-lite
 tunnel source 2001:db8:7::2
 tunnel destination 2001:db8:aaaa::1
!
`

func TestAccessConfigRoundTrip(t *testing.T) {
	c := mustIOS(t, accessIOS)
	text := renderIOS(c)
	for _, l := range strings.Split(accessIOS, "\n") {
		if strings.HasPrefix(l, " tunnel") && !strings.Contains(text, l+"\n") {
			t.Errorf("line lost: %q", l)
		}
	}
	if again := renderIOS(mustIOS(t, text)); again != text {
		t.Error("not stable")
	}
	if g := c.ifaceByName(linuxName("Tunnel3")).GRE; g.CLATSource != clatFromPD || g.CLATSubnet != 15 || g.Mode != modeCLAT {
		t.Errorf("%+v", g)
	}
}

// An uplink with nothing but router advertisements is a WAN client; the same line on
// another interface stays without effect, as before.
func TestAccessAutoconfUplink(t *testing.T) {
	const lines = "router-id 192.0.2.1\ninterface eth0\n ipv6 address autoconfig\n!\n"
	if c := mustIOS(t, lines); c.WAN != nil {
		t.Fatalf("WAN client without a tunnel: %+v", c.WAN)
	}
	for _, tun := range []string{
		"interface Tunnel1\n ip address 192.0.0.1 255.255.255.255\n tunnel mode nat64 clat\n tunnel source eth0\n tunnel clat source autoconfig\n",
		"interface Tunnel1\n tunnel mode ds-lite\n tunnel source eth0\n tunnel destination dhcp\n",
	} {
		c := mustIOS(t, lines+tun)
		if w := c.WAN; w == nil || w.Interface != "eth0" || w.Mode != "none" || w.AcceptRA == nil || !*w.AcceptRA || w.DHCPv6PD {
			t.Fatalf("WAN client %+v", c.WAN)
		}
		text := renderIOS(c)
		if !strings.Contains(text, " ipv6 address autoconfig\n") || renderIOS(mustIOS(t, text)) != text {
			t.Errorf("does not round trip:\n%s", text)
		}
	}
}

func TestAccessValidation(t *testing.T) {
	base := "router-id 192.0.2.1\ninterface eth0\n ipv6 address 2001:db8:7::2/64\n!\ninterface Tunnel1\n tunnel source eth0\n"
	for lines, want := range map[string]string{
		" tunnel mode ds-lite\n":                                "needs a tunnel destination",
		" tunnel mode ds-lite\n tunnel destination 192.0.2.9\n": "AFTR",
		" tunnel mode ds-lite\n tunnel destination 2001:db8::1\n ipv6 address 2001:db8:5::1/64\n":            "carries IPv4 only",
		" tunnel mode ds-lite\n tunnel destination 2001:db8::1\n tunnel key 4\n":                             "no key",
		" tunnel mode nat64 clat\n tunnel destination 2001:db8::1\n":                                         "no tunnel destination",
		" tunnel mode nat64 clat\n tunnel nat64 prefix 2001:db8::/95\n":                                      "length 32, 40",
		" tunnel mode nat64 clat\n tunnel clat source 2001:db8::/97\n":                                       "length 32, 40",
		" tunnel mode nat64 clat\n tunnel nat64 prefix 2001:db8::/32\n tunnel clat source 2001:db8:1::/96\n": "overlap",
		" tunnel mode nat64 clat\n tunnel ttl 5\n":                                                           "do not apply",
	} {
		if _, err := parseIOS(base + lines + "!\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", lines, err, want)
		}
	}
	// what is only missing is no error: the interface says so
	mustIOS(t, base+" tunnel mode nat64 clat\n!\n")
}

func TestAccessFirewall(t *testing.T) {
	c := mustIOS(t, accessIOS+"firewall\n input-policy drop\n forward-policy drop\n!\n")
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	dev := linuxName("Tunnel1")
	for _, want := range []string{
		fmt.Sprintf(`oifname %q meta nfproto ipv6 counter accept comment "464xlat"`, dev),
		fmt.Sprintf(`iifname %q meta nfproto ipv6 counter accept comment "464xlat"`, dev),
		"meta nfproto ipv6 meta l4proto 4", "udp dport 546", "ip6 saddr 2001:db8:aaaa::1/128 meta l4proto 4",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
}

// fakeAccess is the kernel's side in memory.
type fakeAccess struct {
	ups    map[string]accessUplink
	up     bool
	cmds   []string
	sys    map[string]string
	loaded []clatSnap
	noBPF  error
	closed int

	nfts    []string
	flushed []netip.Addr
}

func (f *fakeAccess) uplink(n string) (accessUplink, bool) { u, ok := f.ups[n]; return u, ok }
func (f *fakeAccess) isUp(string) (bool, int)              { return f.up, 9 }
func (f *fakeAccess) setUp(_ string, up bool) error        { f.up = up; return nil }
func (f *fakeAccess) ip(a ...string) error                 { f.cmds = append(f.cmds, strings.Join(a, " ")); return nil }
func (f *fakeAccess) nft(s string) error {
	f.nfts = append(f.nfts, s)
	return nil
}
func (f *fakeAccess) flushNAT(a netip.Addr) { f.flushed = append(f.flushed, a) }
func (f *fakeAccess) sysctl(k, v string) (string, error) {
	old := f.sys[k]
	f.sys[k] = v
	return old, nil
}
func (f *fakeAccess) newCLATFast(_ int, s clatSnap) (clatFast, error) {
	if f.noBPF != nil {
		return nil, f.noBPF
	}
	return (*fakeCLATFast)(f), (*fakeCLATFast)(f).load(s)
}

type fakeCLATFast fakeAccess

func (f *fakeCLATFast) load(s clatSnap) error      { f.loaded = append(f.loaded, s); return nil }
func (f *fakeCLATFast) counters() (uint64, uint64) { return 1, 2 }
func (f *fakeCLATFast) close()                     { f.closed++ }

type v6accRig struct {
	*accessTunnel
	k    *fakeAccess
	ic   InterfaceConf
	pd   netip.Prefix
	opt  []byte
	rib  *MainRIB
	fib  *fakeFIB
	look func(string) ([]netip.Addr, error)
}

func newV6AccRig(t *testing.T, g GREConfig, addrs ...string) *v6accRig {
	r := &v6accRig{fib: &fakeFIB{routes: map[netip.Prefix]Route{}}}
	r.rib = newMainRIB(r.fib)
	r.ic = InterfaceConf{Name: "Tunnel1", GRE: &g, Addresses: addrs}
	r.k = &fakeAccess{sys: map[string]string{"net/ipv6/conf/eth0/proxy_ndp": "0"}, ups: map[string]accessUplink{"eth0": {Name: "eth0", Index: 2, Up: true, MTU: 1500,
		MAC: []byte{2, 0, 0, 0, 0, 1}, Addrs: []netip.Prefix{netip.MustParsePrefix("2001:db8:7:7::5/64")}}}}
	r.accessTunnel = newAccessTunnel("Tunnel1", accessEnv{
		conf:      func() (InterfaceConf, bool) { return r.ic, true },
		uplink:    func(s string) string { return s },
		delegated: func(string) netip.Prefix { return r.pd },
		option:    func(string, uint16) []byte { return r.opt },
		lookup:    func(_ context.Context, h string) ([]netip.Addr, error) { return r.look(h) },
		rib:       func(string) *MainRIB { return r.rib },
	}, r.k)
	if g.Mode == modeCLAT {
		r.x = newCLATXlat()
	}
	return r
}

// check steps and compares the state of the interface: "" is up.
func (r *v6accRig) check(t *testing.T, what, problem string) {
	t.Helper()
	r.step(time.Now())
	if r.st.Problem != problem && (problem == "" || !strings.Contains(r.st.Problem, problem)) {
		t.Fatalf("%s: problem %q, want %q", what, r.st.Problem, problem)
	}
	if r.k.up != (problem == "") {
		t.Fatalf("%s: up is %v", what, r.k.up)
	}
}

func (r *v6accRig) back(t *testing.T, want string) {
	t.Helper()
	var got []string
	for p, e := range r.fib.routes {
		if e.Proto == protoAccess {
			got = append(got, p.String())
		}
	}
	if strings.Join(got, " ") != want {
		t.Fatalf("routes %v, want %q", got, want)
	}
}

func TestCLATFollowsTheUplink(t *testing.T) {
	r := newV6AccRig(t, GREConfig{Mode: modeCLAT, Source: "eth0", CLATSource: clatFromPD, CLATSubnet: 15})
	r.check(t, "nothing known", "no NAT64 prefix")
	if !r.lookedUp(ipv4onlyName, []netip.Addr{nat64Embed(clatPLAT, netip.MustParseAddr("192.0.0.170"))}, nil) {
		t.Fatal("lookup refused")
	}
	r.check(t, "no delegation", "no prefix is delegated")
	r.back(t, "")
	r.pd = netip.MustParsePrefix("2001:db8:100::/56")
	r.check(t, "all known", "")
	r.back(t, "2001:db8:100:f:64:464::/96")
	if s := r.x.snap.Load(); s == nil || s.plat != clatPLAT || len(r.k.loaded) != 1 {
		t.Fatalf("%+v, %d programs", s, len(r.k.loaded))
	}
	// an advertisement wins over DNS, and its end brings DNS back
	ra := make([]byte, 16)
	ra[0] = 134
	r.hearRA(appendPREF64(ra, nat64WKP, 600*time.Second), time.Now())
	r.check(t, "RA", "")
	if r.st.Remote != "64:ff9b::/96" || r.st.LearnedFrom != "router advertisement" {
		t.Errorf("%+v", r.st)
	}
	r.step(time.Now().Add(time.Hour))
	if r.st.Remote != clatPLAT.String() {
		t.Errorf("after the lifetime: %+v", r.st)
	}
	// renumbered while it runs
	r.pd = netip.MustParsePrefix("2001:db8:200::/56")
	r.check(t, "renumbered", "")
	r.back(t, "2001:db8:200:f:64:464::/96")
	// a failed lookup keeps the prefix
	r.lookedUp(ipv4onlyName, nil, errors.New("timeout"))
	r.check(t, "DNS fails", "")
	r.pd = netip.Prefix{}
	r.check(t, "delegation expired", "no prefix is delegated")
	r.back(t, "")
	if r.x.snap.Load() != nil {
		t.Error("still translating")
	}
	r.pd = netip.MustParsePrefix("2001:db8:200::/56")
	r.check(t, "again", "")
	r.back(t, "2001:db8:200:f:64:464::/96")
	r.ic.Shutdown = true
	if r.step(time.Now()); r.k.up {
		t.Error("shutdown is not honoured")
	}
	r.back(t, "")
}

func TestCLATAutoconfProxy(t *testing.T) {
	r := newV6AccRig(t, GREConfig{Mode: modeCLAT, Source: "eth0", NAT64Prefix: clatPLAT.String(), CLATSource: clatFromAutoconf}, "192.0.0.1/32")
	r.k.noBPF = errors.New("not here")
	r.check(t, "start", "")
	a := r.st.Local
	if !slices.Contains(r.k.cmds, "-6 neigh replace proxy "+a+" dev eth0") || r.k.sys["net/ipv6/conf/eth0/proxy_ndp"] != "1" || !strings.Contains(r.st.FastPath, "not here") {
		t.Fatalf("%v %+v", r.k.cmds, r.st)
	}
	r.syncProxy(netip.Addr{}, "")
	if !slices.Contains(r.k.cmds, "-6 neigh del proxy "+a+" dev eth0") || r.k.sys["net/ipv6/conf/eth0/proxy_ndp"] != "0" {
		t.Errorf("not taken back: %v", r.k.cmds)
	}
}

func aftrOption(name string) []byte {
	b, _ := nameWire(name)
	return b
}

func TestDSLiteFollowsTheUplink(t *testing.T) {
	r := newV6AccRig(t, GREConfig{Mode: modeDSLite, Source: "eth0", Destination: aftrFromDHCP})
	r.check(t, "no option", "has not named an AFTR")
	r.opt = aftrOption("aftr.example.net")
	r.check(t, "not resolved", "aftr.example.net is not resolved yet")
	if h, _ := r.wantsLookup(); h != "aftr.example.net" {
		t.Fatalf("looks up %q", h)
	}
	a, b := netip.MustParseAddr("2001:db8:aaaa::1"), netip.MustParseAddr("2001:db8:aaaa::2")
	if r.lookedUp("aftr.example.net", []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("fe80::1")}, nil) {
		t.Error("took an address no AFTR can have")
	}
	r.lookedUp("aftr.example.net", []netip.Addr{a, b}, nil)
	r.check(t, "resolved", "")
	want := "link set dev Tunnel1 mtu 1460 type ip6tnl local 2001:db8:7:7::5 remote 2001:db8:aaaa::1"
	if n := len(r.k.cmds); n != 1 || r.k.cmds[0] != want {
		t.Fatalf("%q", r.k.cmds)
	}
	r.lookedUp("aftr.example.net", []netip.Addr{b, a}, nil) // round robin
	r.check(t, "same", "")
	if len(r.k.cmds) != 1 {
		t.Errorf("changed the tunnel for nothing: %q", r.k.cmds)
	}
	r.lookedUp("aftr.example.net", []netip.Addr{b}, nil)
	u := r.k.ups["eth0"]
	u.Addrs = []netip.Prefix{netip.MustParsePrefix("2001:db8:8:8::5/64")}
	r.k.ups["eth0"] = u
	r.check(t, "moved", "")
	if got := r.k.cmds[len(r.k.cmds)-1]; !strings.HasSuffix(got, "local 2001:db8:8:8::5 remote 2001:db8:aaaa::2") {
		t.Errorf("%q", got)
	}
	u.Addrs = nil
	r.k.ups["eth0"] = u
	r.check(t, "no address", "no global IPv6 address")
}

func TestAFTRNameOption(t *testing.T) {
	if n, ok := parseAFTRName(aftrOption("AFTR.Example.net")); !ok || n != "aftr.example.net" {
		t.Errorf("%q %v", n, ok)
	}
	ok := aftrOption("aftr.example.net")
	for name, b := range map[string][]byte{"empty": nil, "root": {0}, "no end": ok[:len(ok)-1], "two names": append(slices.Clone(ok), ok...),
		"pointer": {4, 'a', 'f', 't', 'r', 0xc0, 0}, "address": aftrOption("192.0.2.1"), "script": append([]byte{5, '$', '(', 'i', 'd', ')'}, 0), "newline": {4, 'a', '\n', 'b', 'c', 0}} {
		if n, good := parseAFTRName(b); good {
			t.Errorf("%s: accepted %q", name, n)
		}
	}
}

func TestAccessDHCPOptions(t *testing.T) {
	var a accessDHCP
	wake := make(chan struct{}, 1)
	a.require("Tunnel4", "eth0", []uint16{o6AFTR}, wake)
	c := &dhcp6Client{duid: duidLL([]byte{2, 0, 0, 0, 0, 1}), codes: func() []uint16 { return a.codes("eth0") }}
	oro := c.msg(dh6Solicit, nil, nil).get(o6ORO)
	if len(oro) != 4 || binary.BigEndian.Uint16(oro) != o6DNS || binary.BigEndian.Uint16(oro[2:]) != o6AFTR {
		t.Errorf("option request % x", oro)
	}
	rep := &dh6Msg{Type: dh6Reply}
	rep.add(o6AFTR, aftrOption("aftr.example.net"))
	a.learned("eth0", rep)
	select {
	case <-wake:
	default:
		t.Error("the tunnel was not told")
	}
	if n, _ := parseAFTRName(a.option("eth0", o6AFTR)); n != "aftr.example.net" {
		t.Errorf("%q", n)
	}
	rep.add(o6AFTR, aftrOption("other.example.net")) // RFC 6334: more than one is discarded
	if a.learned("eth0", rep); a.option("eth0", o6AFTR) != nil {
		t.Error("took one of two")
	}
	a.release("Tunnel4")
	if a.learned("eth0", rep); len(a.codes("eth0")) != 0 || a.option("eth0", o6AFTR) != nil {
		t.Error("not released")
	}

	q := infoRequest(duidLL([]byte{2, 0, 0, 0, 0, 1}), []uint16{o6AFTR}, 0)
	ans := &dh6Msg{Type: dh6Reply, XID: q.XID}
	ans.add(o6ServerID, []byte{0, 3, 0, 1, 2, 2, 2, 2, 2, 2})
	ans.add(o6ClientID, q.get(o6ClientID))
	if _, ok := infoReply(ans.encode(), q); !ok {
		t.Error("answer refused")
	}
	other := *ans
	other.XID++
	if _, ok := infoReply(other.encode(), q); ok {
		t.Error("answer to another request accepted")
	}
	if infoRefresh(ans) != 24*time.Hour {
		t.Error("default refresh time")
	}
	ans.add(o6InfoRefresh, []byte{0, 0, 0, 1})
	if infoRefresh(ans) != 600*time.Second {
		t.Error("refresh time is not bounded")
	}
}

func TestUpstreamAddrs(t *testing.T) {
	const f = `20010db8000700070000000000000005 02 40 00 00     eth0
fd000000000000000000000000000005 02 40 00 80     eth0
20010db8000700070000000000000099 02 40 00 01     eth0
20010db8000700070000000000000077 02 40 00 40     eth0
20010db8000900090000000000000001 02 40 00 80     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
20010db8000700070000000000000006 03 40 00 80     eth1
`
	got := fmt.Sprint(upstreamAddrs(f, "eth0"))
	if got != "[2001:db8:9:9::1/64 2001:db8:7:7::5/64 fd00::5/64]" {
		t.Error(got)
	}
}
