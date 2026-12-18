package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// The client sends its identifier and vendor class, installs the classless routes with
// its distance instead of the default route, and releases the lease when removed.
func TestWANDHCPClientOptionsRoutesRelease(t *testing.T) {
	pool := testPool(t, newClock(), func(c *DHCPIfaceConf) {
		c.Routes = []DHCPRouteConf{{Prefix: "0.0.0.0/0", Gateway: "10.50.0.1"}, {Prefix: "172.16.0.0/12", Gateway: "10.50.0.254"}}
	})
	pool.now = time.Now
	var mu sync.Mutex
	var seen []*dhcpPacket
	server := func(b []byte, to net.Addr) [][]byte {
		req, _ := parseDHCP(b)
		mu.Lock()
		seen = append(seen, req)
		mu.Unlock()
		return poolServer(pool)(b, to)
	}
	w, fib, ops, omu := testWAN(t, &WANConfig{Interface: "eth9", Mode: "dhcp", Classless: true, Distance: 50,
		ClientID: &DHCPClientID{ASCII: "wan-1"}, VendorClass: "bgprouter"})
	w.open4 = func(string) (net.PacketConn, error) { return newFakePC(server), nil }
	w.ifindex = func(string) int { return 9 }
	w.release = func() bool { return true }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.runDHCP4(ctx); close(done) }()
	waitFor(t, 3*time.Second, "lease", func() bool { return w.Status().State == "bound" })
	def, ok := fib.routes[netip.MustParsePrefix("0.0.0.0/0")]
	r172, ok2 := fib.routes[netip.MustParsePrefix("172.16.0.0/12")]
	if !ok || !ok2 || def.Distance != 50 || r172.NextHop.String() != "10.50.0.254" || r172.Proto != "dhcp" {
		t.Fatalf("routes %+v", fib.routes)
	}
	if st := w.Status(); len(st.Routes) != 2 || st.Distance != 50 || st.RenewAt == "" {
		t.Fatalf("status %+v", st)
	}
	mu.Lock()
	first := seen[0]
	mu.Unlock()
	if string(first.Options[optClientID]) != "\x00wan-1" || string(first.Options[60]) != "bgprouter" || !wantsOpt(first, optClassless) {
		t.Fatalf("client options %v", first.Options)
	}
	if l := pool.leases[netip.MustParseAddr("10.50.0.100")]; l == nil || l.ClientID != "0077616e2d31" {
		t.Fatalf("server lease %+v", l)
	}
	cancel()
	<-done
	mu.Lock()
	last := seen[len(seen)-1]
	mu.Unlock()
	if last.msgType() != dhcpRelease || last.CIAddr.String() != "10.50.0.100" {
		t.Fatalf("no RELEASE on stop: %+v", last)
	}
	if len(fib.routes) != 0 {
		t.Fatalf("routes left after release: %+v", fib.routes)
	}
	omu.Lock()
	if lo := (*ops)[len(*ops)-1]; !lo.del {
		t.Fatalf("address not removed: %+v", *ops)
	}
	omu.Unlock()
	if _, ok := pool.leases[netip.MustParseAddr("10.50.0.100")]; ok {
		t.Fatal("server kept the released lease")
	}
}

func TestWANDHCPClientConfig(t *testing.T) {
	bad := []WANConfig{
		{Interface: "eth0", Mode: "static", Address: "203.0.113.2/24", Gateway: "203.0.113.1", Distance: 5},
		{Interface: "eth0", ClientID: &DHCPClientID{Hex: "zz"}},
		{Interface: "eth0", ClientID: &DHCPClientID{Hex: "0102", ASCII: "x"}},
		{Interface: "eth0", ClientID: &DHCPClientID{ASCII: "a b"}},
		{Interface: "eth0", Distance: 256},
		{Interface: "eth0", VendorClass: "a\nb"},
	}
	for i, c := range bad {
		if err := c.validate(); err == nil {
			t.Errorf("case %d accepted: %+v", i, c)
		}
	}
	w := &WANConfig{Interface: "eth0", ClientID: &DHCPClientID{Interface: "eth1"}}
	mac := mustMAC("02:00:00:00:00:01")
	id := w.clientIDBytes(mac, func(string) (net.HardwareAddr, error) { return mustMAC("02:00:00:00:00:02"), nil })
	if string(id) != "\x01\x02\x00\x00\x00\x00\x02" {
		t.Fatalf("interface client-id %x", id)
	}
	if id := (&WANConfig{}).clientIDBytes(mac, nil); string(id) != "\x01\x02\x00\x00\x00\x00\x01" {
		t.Fatalf("default client-id %x", id)
	}
}

func TestDHCPClientSanitizesT1T2(t *testing.T) {
	h := time.Hour
	for _, c := range []struct{ t1, t2, w1, w2 time.Duration }{
		{0, 0, h / 2, h * 7 / 8},           // T1 0 would renew without pause
		{h / 4, h / 2, h / 4, h / 2},       // sane values are kept
		{2 * h, 3 * h, h / 2, h * 7 / 8},   // beyond the lease
		{h / 2, h / 4, h / 2, h * 7 / 8},   // T2 before T1
		{h * 15 / 16, 0, h / 2, h * 7 / 8}, // T1 after the default T2
	} {
		if g1, g2 := sanitizeT1T2(h, c.t1, c.t2); g1 != c.w1 || g2 != c.w2 {
			t.Errorf("%v %v: got %v %v, want %v %v", c.t1, c.t2, g1, g2, c.w1, c.w2)
		}
	}
}

// QA: an Ethernet WAN whose PD client is removed while the router runs takes the LAN
// addresses numbered from the prefix back, and withdraws the prefix from the RAs; at
// router shutdown they stay.
func TestWANPDStopRemovesLANAddresses(t *testing.T) {
	for _, running := range []bool{true, false} {
		w, _, ops, mu := testWAN(t, &WANConfig{Interface: "eth9", DHCPv6PD: true, PDLAN: []PDLANConf{{Interface: "lan0", SubnetID: 1}}})
		w.release = func() bool { return running }
		var withdrawn []netip.Prefix
		w.onPD = func(_ string, p netip.Prefix, valid, _ time.Duration) {
			if valid == 0 {
				withdrawn = append(withdrawn, p)
			}
		}
		ia := &iaPD{T1: time.Hour, T2: 2 * time.Hour, Prefix: netip.MustParsePrefix("2001:db8:100::/56"), Preferred: 3 * time.Hour, Valid: 4 * time.Hour}
		w.bindPD(ia, nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		w.maintainPD(ctx, nil, ia, nil)
		mu.Lock()
		last := (*ops)[len(*ops)-1]
		mu.Unlock()
		if running && (!last.del || last.p.String() != "2001:db8:100:1::1/64" || len(withdrawn) != 1) {
			t.Errorf("stop while running: ops %+v withdrawn %v", *ops, withdrawn)
		}
		if !running && (last.del || len(withdrawn) != 0) {
			t.Errorf("shutdown removed the LAN address: %+v", *ops)
		}
	}
}

// A Renew answered with NoBinding (the server lost the delegation) is told apart from
// other failures, so the client solicits again instead of renewing until expiry; an
// IA_PD with the old prefix at lifetime 0 and a new one selects the new one.
func TestPDNoBindingAndRenumber(t *testing.T) {
	ia := make([]byte, 12)
	binary.BigEndian.PutUint32(ia, 1)
	nb := appendDH6Opts(slices.Clone(ia), []dh6Opt{{o6Status, append(dh6Status(3), "gone"...)}})
	if _, err := parseIAPD(nb); !errors.Is(err, errDH6NoBinding) {
		t.Fatalf("NoBinding: %v", err)
	}
	pfx := func(p string, pref, valid uint32) []byte {
		b := binary.BigEndian.AppendUint32(nil, pref)
		b = binary.BigEndian.AppendUint32(b, valid)
		pp := netip.MustParsePrefix(p)
		b = append(b, byte(pp.Bits()))
		return append(b, pp.Addr().AsSlice()...)
	}
	both := appendDH6Opts(slices.Clone(ia), []dh6Opt{{o6IAPrefix, pfx("2001:db8:1::/56", 0, 0)}, {o6IAPrefix, pfx("2001:db8:2::/56", 1800, 3600)}})
	got, err := parseIAPD(both)
	if err != nil || got.Prefix != netip.MustParsePrefix("2001:db8:2::/56") {
		t.Fatalf("%+v %v", got, err)
	}
}
