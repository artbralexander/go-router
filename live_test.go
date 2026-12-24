package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testPort atomic.Uint32

// freePort gives a port nothing listens on, never the same one twice in a test run. It is
// below the ports the system hands out by itself: one from ":0" is free only until the
// next connection or listener of a parallel test gets it, before the caller opens it.
func freePort(t *testing.T, host string) int {
	t.Helper()
	const first, count = 15000, 15000
	testPort.CompareAndSwap(0, uint32(1+os.Getpid()*97%count)) // test processes side by side start apart
	for i := 0; i < 1000; i++ {
		port := first + int(testPort.Add(1))%count
		if l, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port))); err == nil {
			l.Close()
			return port
		}
	}
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", host, err)
	}
	l.Close()
	t.Fatalf("no free port on %s from %d to %d", host, first, first+count)
	return 0
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func selected(m *MainRIB, p string) *Route {
	for _, r := range m.Selected() {
		if r.Prefix == pfx(p) {
			r := r
			return &r
		}
	}
	return nil
}

// TestBGPLive runs two speakers over loopback TCP and exchanges IPv4 and IPv6 routes.
func TestBGPLive(t *testing.T) {
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ribA, ribB := loopRIB(), loopRIB()
	a, err := newBGP(&BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Networks: []string{"10.10.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1",
			NextHopIPv6: "2001:db8::a"}}}, ip("1.1.1.1"), ribA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Networks: []string{"10.20.0.0/16", "2001:db8:20::/48"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true,
			NextHopIPv6: "2001:db8::b"}}}, ip("2.2.2.2"), ribB)
	if err != nil {
		t.Fatal(err)
	}
	a.log, b.log = discardLogger(), discardLogger()
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelA()
	defer cancelB()
	go a.Run(ctxA)
	go b.Run(ctxB)

	waitFor(t, 10*time.Second, "routes from B", func() bool {
		return selected(ribA, "10.20.0.0/16") != nil && selected(ribA, "2001:db8:20::/48") != nil
	})
	r4, r6 := selected(ribA, "10.20.0.0/16"), selected(ribA, "2001:db8:20::/48")
	if r4.NextHop != ip("127.0.0.2") || r4.Distance != distEBGP {
		t.Errorf("ipv4 route %+v", r4)
	}
	if r6.NextHop != ip("2001:db8::b") {
		t.Errorf("ipv6 route %+v", r6)
	}
	waitFor(t, 5*time.Second, "route from A", func() bool { return selected(ribB, "10.10.0.0/16") != nil })

	st := a.NeighborStatus()
	if len(st) != 1 || st[0].State != "Established" || st[0].PfxRcvd["ipv4-unicast"] != 1 || st[0].PfxRcvd["ipv6-unicast"] != 1 {
		t.Fatalf("status %+v", st)
	}
	for _, r := range a.RIBStatus() {
		if r.From == "127.0.0.2" && r.ASPath != "65002" {
			t.Errorf("as path %q for %s", r.ASPath, r.Prefix)
		}
	}

	// B goes away gracefully: A must withdraw everything learned from it
	b.Shutdown()
	waitFor(t, 10*time.Second, "withdrawal", func() bool {
		return selected(ribA, "10.20.0.0/16") == nil && selected(ribA, "2001:db8:20::/48") == nil
	})
	// the rest of B is still stopping: A connects again, and must not get a session
	for end := time.Now().Add(2500 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if selected(ribA, "10.20.0.0/16") != nil {
			t.Fatal("a session came up with a router that is stopping")
		}
	}
}

type fakeDP struct {
	mu     sync.Mutex
	local  []net.HardwareAddr
	remote map[string]netip.Addr
	floods map[netip.Addr]bool
}

func newFakeDP(local ...string) *fakeDP {
	d := &fakeDP{remote: map[string]netip.Addr{}, floods: map[netip.Addr]bool{}}
	for _, m := range local {
		hw, _ := net.ParseMAC(m)
		d.local = append(d.local, hw)
	}
	return d
}
func (d *fakeDP) EnsureVNI(*evpnVNI, netip.Addr) error { return nil }
func (d *fakeDP) LocalMACs(*evpnVNI) ([]net.HardwareAddr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]net.HardwareAddr(nil), d.local...), nil
}
func (d *fakeDP) AddRemoteMAC(_ *evpnVNI, m net.HardwareAddr, v netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.remote[m.String()] = v
	return nil
}
func (d *fakeDP) DelRemoteMAC(_ *evpnVNI, m net.HardwareAddr, _ netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.remote, m.String())
	return nil
}
func (d *fakeDP) AddFlood(_ *evpnVNI, v netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.floods[v] = true
	return nil
}
func (d *fakeDP) DelFlood(_ *evpnVNI, v netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.floods, v)
	return nil
}
func (d *fakeDP) has(mac string, vtep string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.remote[mac] == ip(vtep)
}
func (d *fakeDP) flood(vtep string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.floods[ip(vtep)]
}

// TestEVPNLive: two VTEPs exchange IMET and MAC routes over a real BGP session.
func TestEVPNLive(t *testing.T) {
	t.Parallel()
	pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	evpnFam := []string{"evpn"}
	a, _ := newBGP(&BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1", Families: evpnFam}}},
		ip("1.1.1.1"), loopRIB())
	b, _ := newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true, Families: evpnFam}}},
		ip("2.2.2.2"), loopRIB())
	a.log, b.log = discardLogger(), discardLogger()
	dpA, dpB := newFakeDP("aa:aa:aa:00:00:01"), newFakeDP("bb:bb:bb:00:00:02")
	vni := []EVPNVNIConf{{VNI: 100, RouteTarget: "65000:100"}}
	ea, err := newEVPN(&EVPNConfig{VTEP: "10.0.0.1", VNIs: vni}, a, ip("1.1.1.1"), dpA)
	if err != nil {
		t.Fatal(err)
	}
	eb, _ := newEVPN(&EVPNConfig{VTEP: "10.0.0.2", VNIs: vni}, b, ip("2.2.2.2"), dpB)
	ea.log, eb.log = discardLogger(), discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ea.Run(ctx)
	go eb.Run(ctx)
	go a.Run(ctx)
	go b.Run(ctx)

	waitFor(t, 10*time.Second, "flood lists", func() bool { return dpA.flood("10.0.0.2") && dpB.flood("10.0.0.1") })
	waitFor(t, 10*time.Second, "remote MACs", func() bool {
		return dpA.has("bb:bb:bb:00:00:02", "10.0.0.2") && dpB.has("aa:aa:aa:00:00:01", "10.0.0.1")
	})
	// the local MAC on A ages out: B must remove it
	dpA.mu.Lock()
	dpA.local = nil
	dpA.mu.Unlock()
	waitFor(t, 10*time.Second, "MAC withdrawal", func() bool {
		dpB.mu.Lock()
		defer dpB.mu.Unlock()
		_, ok := dpB.remote["aa:aa:aa:00:00:01"]
		return !ok
	})
	st := eb.Status()
	if len(st) != 1 || len(st[0].RemoteVTEPs) != 1 || st[0].ImportRT[0] != "RT:65000:100" {
		t.Fatalf("status %+v", st)
	}
	// a route with a non-matching route target must be ignored
	other := &bgpPath{src: &session{}, Attrs: &pathAttrs{NextHop: ip("10.0.0.9"), ExtCommunities: []uint64{routeTarget(1, 1)}},
		extra: append(make([]byte, 10), 0, 0, 100)}
	mac, _ := net.ParseMAC("cc:cc:cc:00:00:03")
	n, _ := (&evpnRoute{Type: evpnMACIP, RD: rdIP(ip("9.9.9.9"), 1), MAC: mac, Labels: []uint32{100}}).nlri()
	if eb.resolve(n, other) != nil {
		t.Fatal("route with foreign RT was imported")
	}
}
