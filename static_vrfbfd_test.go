package main

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

// A static route in a VRF follows its BFD session, whose socket is bound to the
// VRF device; the configuration that used to be refused is accepted.
func TestStaticBFDInVRF(t *testing.T) {
	t.Parallel()
	c, err := parseIOS("router-id 1.1.1.1\nvrf definition red\n!\nip route vrf red 10.0.0.0/8 192.0.2.1 bfd\n")
	if err != nil {
		t.Fatal(err)
	}
	if !needBFD(c) || !vrfStaticBFD(c) {
		t.Fatal("a VRF static route with bfd does not start BFD")
	}
	w := newBFDWire()
	a := w.node(t, "192.0.2.10", BFDConfig{})
	var mu sync.Mutex
	var ifaces []string
	dial := a.dial
	a.mu.Lock()
	a.dial = func(peer, local netip.Addr, iface string, multi bool) (bfdSender, error) {
		mu.Lock()
		ifaces = append(ifaces, iface)
		mu.Unlock()
		return dial(peer, local, iface, multi)
	}
	a.mu.Unlock()
	g := newStaticRig(t)
	g.s.vrf = "red"
	g.s.bfd = func() *BFD { return a }
	g.s.set(c.VRFs[0].StaticRoutes)
	if _, ok := g.sel("10.0.0.0/8"); ok {
		t.Fatal("route used before its BFD session is up")
	}
	w.node(t, "192.0.2.1", BFDConfig{Peers: []BFDPeerConf{fastBFD("192.0.2.10")}})
	eventually(t, 15*time.Second, "route after BFD up", func() bool { _, ok := g.sel("10.0.0.0/8"); return ok })
	mu.Lock()
	if len(ifaces) == 0 || ifaces[0] != "red" {
		t.Errorf("session socket bound to %v, want the VRF device red", ifaces)
	}
	mu.Unlock()
	w.mu.Lock()
	w.cut = true
	w.mu.Unlock()
	eventually(t, 5*time.Second, "route withdrawn after BFD down", func() bool { _, ok := g.sel("10.0.0.0/8"); return !ok })
	g.s.set(nil)
	eventually(t, 2*time.Second, "watch released", func() bool { return len(a.Status().Peers) == 0 })
}
