package main

import (
	"context"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestBFDStrictLive(t *testing.T) {
	t.Parallel()
	port := freePort(t, "127.0.0.2")
	mk := func(local, peer string, asn, remote uint32, passive bool) *BGP {
		n := NeighborConfig{Address: peer, LocalAddress: local, RemoteAS: remote, Passive: passive, Port: port, Families: []string{"ipv4"}, BFD: passive, BFDStrict: passive}
		c := &BGPConfig{ASN: asn, HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{n}, Listen: local + ":" + strconv.Itoa(port)}
		if !passive {
			c.Networks = []string{"192.0.2.0/24"}
		}
		b, err := newBGP(c, ip(local), newMainRIB(nil))
		if err != nil {
			t.Fatal(err)
		}
		b.log = discardLogger()
		return b
	}
	a, b := mk("127.0.0.1", "127.0.0.2", 65001, 65002, false), mk("127.0.0.2", "127.0.0.1", 65002, 65001, true)
	engine := newBFD(nil)
	engine.dial = func(peer, local netip.Addr, _ string, multi bool) (bfdSender, error) {
		return &bfdMemSender{local: local, peer: peer, multi: multi}, nil
	}
	b.bfd = engine
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	go a.Run(ctx)

	p := b.peerAt(ip("127.0.0.1"))
	waitFor(t, 12*time.Second, "pending incoming connection", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.bfdKeys) > 0 && len(p.sessions) > 0
	})
	set := func(st uint8) {
		engine.mu.Lock()
		var out []func()
		for _, sess := range engine.sessions {
			out = append(out, engine.setState(sess, st, 0, time.Now())...)
		}
		engine.mu.Unlock()
		runAll(out)
	}
	check := func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.est != nil }
	if check() {
		t.Fatal("established too early")
	}
	set(bfdUp)
	waitFor(t, 6*time.Second, "initial advertisement", func() bool { return check() && len(b.RIBStatus()) == 1 })
	set(bfdDown)
	waitFor(t, 5*time.Second, "BFD withdrawal", func() bool { return !check() && len(b.RIBStatus()) == 0 })
	set(bfdUp)
	waitFor(t, 12*time.Second, "recovery", func() bool { return check() && len(b.RIBStatus()) == 1 })
}
func TestBFDMode(t *testing.T) {
	for _, mode := range []string{"single-hop", "multi-hop"} {
		c, e := parseIOS("router-id 1.1.1.1\nrouter bgp 65000\n neighbor 10.0.0.2 remote-as 65001\n neighbor 10.0.0.2 fall-over bfd " + mode + " strict-mode profile quick\n address-family ipv4 unicast\n  neighbor 10.0.0.2 activate\n exit-address-family\n")
		if e != nil {
			t.Fatal(e)
		}
		n := c.BGP.Neighbors[0]
		s := renderIOS(c)
		d, e := parseIOS(s)
		if e != nil || !reflect.DeepEqual(c, d) || !n.BFDStrict || n.BFDMode != mode || !n.BFD || n.BFDProfile != "quick" {
			t.Fatal(s, e, n, d.BGP.Neighbors[0])
		}
		b := newBFD(nil)
		b.dial = func(peer, local netip.Addr, _ string, multi bool) (bfdSender, error) {
			return &bfdMemSender{local: local, peer: peer, multi: multi}, nil
		}
		n.TTLSecurity = 1
		p := &Peer{cfg: n, bgp: &BGP{bfd: b, log: discardLogger()}, addr: ip(n.Address)}
		multi := mode == "multi-hop"
		cancel := b.Watch(p.addr, netip.Addr{}, "", multi, "", func(bool) {})
		for _, sess := range b.sessions {
			runAll(b.setState(sess, bfdUp, 0, time.Now()))
		}
		stop := p.watchBFD()
		if len(b.sessions) != 1 || !p.bfdReady() {
			t.Fatal("failed to join active session", mode)
		}
		stop()
		cancel()
	}
	o, e := decodeOpen(encodeOpen(&bgpOpenMsg{RouterID: ip("1.1.1.1"), ASN: 65000, BFDStrict: true})[bgpHeaderLen:])
	if e != nil || !o.BFDStrict {
		t.Fatal(o, e)
	}
}
