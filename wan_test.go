package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePC is an in-memory PacketConn whose peer is a handler function
// (a DHCP server under test).
type fakePC struct {
	mu       sync.Mutex
	handler  func(pkt []byte, to net.Addr) [][]byte
	in       chan []byte
	deadline time.Time
	closed   chan struct{}
	once     sync.Once
	sent     []net.Addr
}

func newFakePC(h func([]byte, net.Addr) [][]byte) *fakePC {
	return &fakePC{handler: h, in: make(chan []byte, 16), closed: make(chan struct{})}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func (c *fakePC) WriteTo(b []byte, to net.Addr) (int, error) {
	c.mu.Lock()
	c.sent = append(c.sent, to)
	c.mu.Unlock()
	for _, r := range c.handler(append([]byte(nil), b...), to) {
		c.in <- r
	}
	return len(b), nil
}

func (c *fakePC) ReadFrom(b []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dl := c.deadline
	c.mu.Unlock()
	var tc <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		tc = t.C
	}
	select {
	case p := <-c.in:
		return copy(b, p), &net.UDPAddr{}, nil
	case <-tc:
		return 0, nil, timeoutErr{}
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakePC) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *fakePC) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *fakePC) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *fakePC) SetWriteDeadline(time.Time) error { return nil }
func (c *fakePC) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

// poolServer answers client packets with our own DHCP server pool.
func poolServer(p *dhcpPool) func([]byte, net.Addr) [][]byte {
	return func(b []byte, _ net.Addr) [][]byte {
		req, err := parseDHCP(b)
		if err != nil {
			return nil
		}
		if rep := p.handle(req); rep != nil {
			return [][]byte{rep.encode()}
		}
		return nil
	}
}

func TestDHCPClientAgainstServer(t *testing.T) {
	clk := newClock()
	pool := testPool(t, clk, func(c *DHCPIfaceConf) { c.DNS = []string{"10.50.0.1", "9.9.9.9"} })
	pc := newFakePC(poolServer(pool))
	c := &dhcpClient{conn: pc, mac: mustMAC("02:00:00:00:00:42"), hostname: "router", now: clk.now}
	ctx := context.Background()
	l, err := c.acquire(ctx, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	if l.IP.String() != "10.50.0.100/24" || l.Router.String() != "10.50.0.1" || l.Server.String() != "10.50.0.1" ||
		len(l.DNS) != 2 || l.DNS[1].String() != "9.9.9.9" || l.Lease != time.Hour || l.T1 != 30*time.Minute || l.T2 != 3150*time.Second {
		t.Fatalf("lease %+v", l)
	}
	if pool.leases[l.IP.Addr()].Hostname != "router" {
		t.Fatal("hostname option not sent")
	}
	// renewal is unicast to the server, rebinding is broadcast
	clk.add(31 * time.Minute)
	nl, err := c.renew(ctx, l, false)
	if err != nil || nl.IP != l.IP {
		t.Fatalf("renew: %v %+v", err, nl)
	}
	if last := pc.sent[len(pc.sent)-1].(*net.UDPAddr); !last.IP.Equal(net.IPv4(10, 50, 0, 1)) || last.Port != 67 {
		t.Fatalf("renew sent to %v", last)
	}
	if _, err := c.renew(ctx, l, true); err != nil {
		t.Fatal(err)
	}
	if last := pc.sent[len(pc.sent)-1].(*net.UDPAddr); !last.IP.Equal(net.IPv4bcast) {
		t.Fatalf("rebind sent to %v", last)
	}
	// the server forgot us and gave the address away: NAK
	pool.leases = map[netip.Addr]*dhcpLease{l.IP.Addr(): {IP: l.IP.Addr(), MAC: "02:00:00:00:00:99", Expiry: clk.t.Add(time.Hour)}}
	if _, err := c.renew(ctx, l, false); !errors.Is(err, errNak) {
		t.Fatalf("want NAK, got %v", err)
	}
	// INIT-REBOOT hint: ask for the previous address again
	pool.leases = map[netip.Addr]*dhcpLease{}
	if l2, err := c.acquire(ctx, netip.MustParseAddr("10.50.0.102")); err != nil || l2.IP.Addr().String() != "10.50.0.102" {
		t.Fatalf("requested address not honoured: %v %+v", err, l2)
	}
	// no server: times out
	quiet := &dhcpClient{conn: newFakePC(func([]byte, net.Addr) [][]byte { return nil }), mac: c.mac, now: clk.now}
	tctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err := quiet.acquire(tctx, netip.Addr{}); err == nil {
		t.Fatal("acquire without a server succeeded")
	}
}

type addrOp struct {
	ifname string
	p      netip.Prefix
	del    bool
	valid  uint32
}

func testWAN(t *testing.T, cfg *WANConfig) (*WAN, *fakeFIB, *[]addrOp, *sync.Mutex) {
	t.Helper()
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	w := newWAN(cfg, newMainRIB(fib))
	w.log = discardLogger()
	var mu sync.Mutex
	ops := &[]addrOp{}
	w.setAddr = func(n string, p netip.Prefix, v, _ uint32) error {
		mu.Lock()
		defer mu.Unlock()
		*ops = append(*ops, addrOp{n, p, false, v})
		return nil
	}
	w.delAddr = func(n string, p netip.Prefix) error {
		mu.Lock()
		defer mu.Unlock()
		*ops = append(*ops, addrOp{n, p, true, 0})
		return nil
	}
	w.mac = func(string) (net.HardwareAddr, error) { return mustMAC("02:00:00:00:00:42"), nil }
	return w, fib, ops, &mu
}

func TestWANDHCPBindsAddressRouteAndDNS(t *testing.T) {
	pool := testPool(t, newClock(), func(c *DHCPIfaceConf) { c.DNS = []string{"10.50.0.53"} })
	pool.now = time.Now
	w, fib, ops, mu := testWAN(t, &WANConfig{Interface: "eth9"})
	w.open4 = func(string) (net.PacketConn, error) { return newFakePC(poolServer(pool)), nil }
	var dns []netip.Addr
	var dmu sync.Mutex
	w.onDNS = func(s []netip.Addr) { dmu.Lock(); dns = s; dmu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.runDHCP4(ctx); close(done) }()
	waitFor(t, 3*time.Second, "lease", func() bool { return w.Status().State == "bound" })
	st := w.Status()
	if st.Address != "10.50.0.100/24" || st.Gateway != "10.50.0.1" || len(st.DNS) != 1 || st.DNS[0] != "10.50.0.53" {
		t.Fatalf("status %+v", st)
	}
	mu.Lock()
	if len(*ops) != 1 || (*ops)[0] != (addrOp{"eth9", netip.MustParsePrefix("10.50.0.100/24"), false, 3600}) {
		t.Fatalf("address ops %+v", *ops)
	}
	mu.Unlock()
	if r, ok := fib.routes[netip.MustParsePrefix("0.0.0.0/0")]; !ok || r.NextHop.String() != "10.50.0.1" || r.Proto != "dhcp" {
		t.Fatalf("default route %+v", fib.routes)
	}
	dmu.Lock()
	if len(dns) != 1 || dns[0].String() != "10.50.0.53" {
		t.Fatalf("dns hook got %v", dns)
	}
	dmu.Unlock()
	cancel()
	<-done
}

func TestWANStaticDNSOverride(t *testing.T) {
	w, _, _, _ := testWAN(t, &WANConfig{Interface: "eth9", DNS: []string{"1.1.1.1"}})
	w.dns4 = []netip.Addr{netip.MustParseAddr("10.0.0.53")}
	if s := w.Status().DNS; len(s) != 1 || s[0] != "1.1.1.1" {
		t.Fatalf("configured DNS must override learned servers: %v", s)
	}
	bad := []WANConfig{
		{Interface: ""},
		{Interface: "eth0", Mode: "pppoe"},
		{Interface: "eth0", Mode: "static", Address: "203.0.113.2/24", Gateway: "198.51.100.1"},
		{Interface: "eth0", Mode: "static", Address: "203.0.113.2"},
		{Interface: "eth0", PDLAN: []PDLANConf{{Interface: "lan1"}}},
		{Interface: "eth0", DHCPv6PD: true, PDLength: 80},
		{Interface: "eth0", Mode: "none"},
		{Interface: "eth0", Mode: "none", DHCPv6PD: true, Address: "203.0.113.2/24"},
	}
	for i, c := range bad {
		if err := c.validate(); err == nil {
			t.Errorf("case %d accepted: %+v", i, c)
		}
	}
}

// An IPv6-only uplink: prefix delegation with no "ip address dhcp", with and without a hint.
func TestWANPrefixDelegationOnly(t *testing.T) {
	for _, line := range []string{"ipv6 dhcp client pd", "ipv6 dhcp client pd hint ::/56"} {
		c, err := parseIOS("router-id 192.0.2.1\ninterface eth0\n " + line +
			"\ninterface lan0\n ipv6 address dhcp-pd subnet-id 1\n")
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if c.WAN == nil || c.WAN.Mode != "none" || !c.WAN.DHCPv6PD {
			t.Fatalf("%s: wan %+v", line, c.WAN)
		}
		text := renderIOS(c)
		wantLines(t, text, " "+line)
		if strings.Contains(text, "ip address dhcp\n") {
			t.Fatalf("IPv4 DHCP appeared:\n%s", text)
		}
		d, err := parseIOS(text)
		if err != nil || !reflect.DeepEqual(c.WAN, d.WAN) {
			t.Fatalf("round trip: %v\n%s", err, text)
		}
	}
}

func TestWANModeNoneStartsNoIPv4(t *testing.T) {
	w, fib, ops, mu := testWAN(t, &WANConfig{Interface: "eth9", Mode: "none", DHCPv6PD: true})
	w.open4 = func(string) (net.PacketConn, error) {
		t.Error("mode none opened a DHCPv4 socket")
		return nil, errors.New("unused")
	}
	w.open6 = func(string) (net.PacketConn, error) { return nil, errors.New("not in this test") }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	waitFor(t, 3*time.Second, "state", func() bool { return w.Status().State == "ipv6-only" })
	select {
	case err := <-done:
		t.Fatalf("Run returned early (%v), which stops the daemon", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*ops) != 0 || len(fib.routes) != 0 {
		t.Fatalf("mode none changed addresses or routes: %+v %+v", *ops, fib.routes)
	}
}

// ---------------------------------------------------------------- DHCPv6-PD

func TestSubPrefix(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:aa00::/56")
	for id, want := range map[uint32]string{0: "2001:db8:aa00::/64", 1: "2001:db8:aa00:1::/64", 255: "2001:db8:aa00:ff::/64"} {
		got, err := subPrefix(p, id)
		if err != nil || got.String() != want {
			t.Errorf("subPrefix(%d) = %v %v, want %s", id, got, err, want)
		}
	}
	if _, err := subPrefix(p, 256); err == nil {
		t.Error("subnet id 256 fits in a /56?")
	}
	if got, err := subPrefix(netip.MustParsePrefix("2001:db8:1:2::/64"), 0); err != nil || got.String() != "2001:db8:1:2::/64" {
		t.Errorf("/64 delegation: %v %v", got, err)
	}
}

// pdServer is a minimal DHCPv6 delegating router.
func pdServer(t *testing.T, prefix string, valid uint32, status uint16) func([]byte, net.Addr) [][]byte {
	serverID := []byte{0, 3, 0, 1, 2, 0, 0, 0, 0, 0xee}
	return func(b []byte, to net.Addr) [][]byte {
		m, err := parseDH6(b)
		if err != nil {
			t.Errorf("bad client message: %v", err)
			return nil
		}
		if ua := to.(*net.UDPAddr); ua.Port != 547 || ua.IP.String() != "ff02::1:2" || ua.Zone == "" {
			t.Errorf("sent to %v", to)
		}
		reply := map[uint8]uint8{dh6Solicit: dh6Advertise, dh6Request: dh6Reply, dh6Renew: dh6Reply, dh6Rebind: dh6Reply}[m.Type]
		if reply == 0 || m.get(o6IAPD) == nil {
			return nil
		}
		if m.Type == dh6Request && !bytesEqual(m.get(o6ServerID), serverID) {
			t.Error("REQUEST without the advertised server id")
		}
		r := &dh6Msg{Type: reply, XID: m.XID}
		r.add(o6ClientID, m.get(o6ClientID))
		r.add(o6ServerID, serverID)
		ia := binary.BigEndian.AppendUint32(nil, 1)
		ia = binary.BigEndian.AppendUint32(ia, 0)
		ia = binary.BigEndian.AppendUint32(ia, 0)
		if status != 0 {
			st := append(binary.BigEndian.AppendUint16(nil, status), "NoPrefixAvail"...)
			ia = appendDH6Opts(ia, []dh6Opt{{o6Status, st}})
		} else {
			p := netip.MustParsePrefix(prefix)
			pd := binary.BigEndian.AppendUint32(nil, valid/2)
			pd = binary.BigEndian.AppendUint32(pd, valid)
			pd = append(pd, byte(p.Bits()))
			a := p.Addr().As16()
			ia = appendDH6Opts(ia, []dh6Opt{{o6IAPrefix, append(pd, a[:]...)}})
		}
		r.add(o6IAPD, ia)
		r.add(o6DNS, netip.MustParseAddr("2001:db8::53").AsSlice())
		return [][]byte{r.encode()}
	}
}

func TestDHCPv6PDCodec(t *testing.T) {
	m := &dh6Msg{Type: dh6Solicit, XID: 0xabcdef}
	m.add(o6ClientID, duidLL(mustMAC("02:00:00:00:00:42")))
	m.add(o6IAPD, encodeIAPD(1, nil, 56))
	back, err := parseDH6(m.encode())
	if err != nil || back.XID != 0xabcdef || back.Type != dh6Solicit || len(back.Opts) != 2 {
		t.Fatalf("round trip: %v %+v", err, back)
	}
	if d := back.get(o6ClientID); !bytesEqual(d, []byte{0, 3, 0, 1, 2, 0, 0, 0, 0, 0x42}) {
		t.Fatalf("DUID-LL %x", d)
	}
	hint, _ := parseDH6Opts(back.get(o6IAPD)[12:])
	if len(hint) != 1 || hint[0].Code != o6IAPrefix || hint[0].Data[8] != 56 {
		t.Fatalf("prefix-length hint %+v", hint)
	}
	if _, err := parseDH6([]byte{1, 0, 0, 0, 0, 1, 0, 9, 1}); err == nil {
		t.Fatal("truncated option accepted")
	}
}

func TestDHCPv6PDClient(t *testing.T) {
	w, _, ops, mu := testWAN(t, &WANConfig{Interface: "eth9", Mode: "dhcp", DHCPv6PD: true, PDLength: 56,
		PDLAN: []PDLANConf{{Interface: "lan1", SubnetID: 1}, {Interface: "lan2", SubnetID: 2}}})
	w.open6 = func(string) (net.PacketConn, error) {
		return newFakePC(pdServer(t, "2001:db8:aa00::/56", 7200, 0)), nil
	}
	type pdEvent struct {
		ifname string
		p      netip.Prefix
		valid  time.Duration
	}
	var events []pdEvent
	var emu sync.Mutex
	w.onPD = func(n string, p netip.Prefix, v, _ time.Duration) {
		emu.Lock()
		events = append(events, pdEvent{n, p, v})
		emu.Unlock()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.runPD(ctx)
	waitFor(t, 3*time.Second, "delegation", func() bool { return w.Status().PDState == "bound" })
	st := w.Status()
	if st.Delegated != "2001:db8:aa00::/56" || len(st.LANPrefixes) != 2 {
		t.Fatalf("status %+v", st)
	}
	if len(st.DNS) != 1 || st.DNS[0] != "2001:db8::53" {
		t.Fatalf("DHCPv6 DNS not learned: %v", st.DNS)
	}
	mu.Lock()
	want := []addrOp{{"lan1", netip.MustParsePrefix("2001:db8:aa00:1::1/64"), false, 7200},
		{"lan2", netip.MustParsePrefix("2001:db8:aa00:2::1/64"), false, 7200}}
	if len(*ops) != 2 || (*ops)[0] != want[0] || (*ops)[1] != want[1] {
		t.Fatalf("LAN addresses %+v", *ops)
	}
	mu.Unlock()
	emu.Lock()
	if len(events) != 2 || events[0] != (pdEvent{"lan1", netip.MustParsePrefix("2001:db8:aa00:1::/64"), 2 * time.Hour}) {
		t.Fatalf("RA hook events %+v", events)
	}
	emu.Unlock()
}

func TestDHCPv6PDNoPrefix(t *testing.T) {
	c := &dhcp6Client{conn: newFakePC(pdServer(t, "", 0, 6)), ifname: "eth9", duid: duidLL(mustMAC("02:00:00:00:00:42")), iaid: 1}
	if _, _, _, err := c.obtain(context.Background()); err == nil {
		t.Fatal("NoPrefixAvail accepted")
	}
}

func TestWriteSysctlPath(t *testing.T) {
	if _, err := os.Stat("/proc/sys/net"); err != nil {
		t.Skip("no /proc/sys")
	}
	if err := writeSysctl("net/does-not-exist", "1"); err == nil {
		t.Fatal("writing a missing sysctl succeeded")
	}
}

func TestWANVRFRoutes(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.1
vrf definition transit
!
interface wan
 vrf forwarding transit
 ip address dhcp
`)
	if err != nil {
		t.Fatal(err)
	}
	stub, fib, _, _ := testWAN(t, c.WAN)
	r := &Router{mrib: newMainRIB(nil), vrfs: &VRFs{byName: map[string]*VRF{"transit": {mrib: stub.mrib}}}}
	w := r.newRouterWAN(c)
	w.setAddr, w.delAddr = stub.setAddr, stub.delAddr
	lease := &dhcpcLease{IP: netip.MustParsePrefix("192.0.2.2/24"), Router: netip.MustParseAddr("192.0.2.1"), Lease: time.Hour}
	w.bind(lease)
	def := netip.MustParsePrefix("0.0.0.0/0")
	if _, ok := r.mrib.Lookup(lease.Router); ok || fib.routes[def].NextHop != lease.Router {
		t.Fatal("wrong gateway table")
	}
	w.unbind(lease)
	if _, ok := fib.routes[def]; ok {
		t.Fatal("gateway survived lease loss")
	}
}

func TestPPPoEVRFRejectDNS(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.1
vrf definition blue
!
vrf definition transit
!
interface access
 vrf forwarding transit
!
interface dial0
 vrf forwarding blue
 ipv6 dhcp client pd hint ::/56
!
pppoe client access dial0 alice ipv6 default-route reject-dns
pppoe client other dial1 bob default-route
pppoe server lan 10.1.0.1 10.1.0.2 1 ipv6 2001:db8::/64 pd 2001:db8:1::/56 56 vrf blue
`)
	if err != nil {
		t.Fatal(err)
	}
	d, err := parseIOS(renderIOS(c))
	if err != nil {
		t.Fatal(err, renderIOS(c))
	}
	entries, err := d.pppSessions()
	if err != nil || entries[0].VRF != "blue" || entries[1].VRF != "blue" || !d.WAN.rejectDNS || d.PPPoE[1].VRF != "" {
		t.Fatal(err, entries)
	}
	v := newMainRIB(nil)
	v.name = "blue"
	r := &Router{mrib: newMainRIB(nil), vrfs: &VRFs{byName: map[string]*VRF{"blue": {mrib: v}}}}
	w := r.newRouterWAN(d)
	if w.mrib != v {
		t.Fatal("wrong PPP RIB")
	}
	cl := dhcp6Client{rejectDNS: d.WAN.rejectDNS}
	if cl.msg(dh6Renew, nil, nil).get(o6ORO) != nil {
		t.Fatal("requested DNS")
	}
	ia := &iaPD{Prefix: netip.MustParsePrefix("2001:db8::/64"), Valid: time.Hour}
	dns := []netip.Addr{netip.MustParseAddr("2001:db8::53")}
	w.bindPD(ia, dns)
	if len(w.Status().DNS) > 0 {
		t.Fatal("accepted unsolicited DNS")
	}
	w.cfg.DNS = []string{"192.0.2.53"}
	if got := w.Status().DNS; len(got) != 1 || got[0] != "192.0.2.53" {
		t.Fatal(got)
	}
	d.PPPoE[2].VRF = "blue"
	if _, err := d.pppSessions(); err == nil {
		t.Fatal("two defaults in blue")
	}
}
