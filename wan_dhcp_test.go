package main

import (
	"context"
	"net"
	"net/netip"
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
