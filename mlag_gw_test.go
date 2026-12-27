package main

import (
	"bytes"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	gwMine  = "02:00:00:00:0a:01"
	gwPeer  = "02:00:00:00:0b:01"
	gwVMAC  = "00:05:73:a0:00:01"
	gwOther = "02:00:00:00:0c:01"
)

func gwMsgs() (own, peer *vpcGatewayMsg) {
	own = &vpcGatewayMsg{Own: []vpcGateway{{VLAN: 10, MAC: gwVMAC, Virtual: true}, {VLAN: 10, MAC: gwMine}, {VLAN: 20, MAC: gwMine}}}
	peer = &vpcGatewayMsg{Own: []vpcGateway{{VLAN: 10, MAC: gwPeer}, {VLAN: 20, MAC: gwPeer}, {VLAN: 20, MAC: gwVMAC, Virtual: true}, {VLAN: 30, MAC: gwPeer}},
		Addrs: []netip.Addr{ip("192.0.2.2"), ip("2001:db8::2")}}
	return own, peer
}

func gwFrame(dst, to string) []byte {
	a := netip.MustParseAddr(to)
	d, _ := net.ParseMAC(dst)
	b := append([]byte(d), 2, 0, 0, 0, 0, 0x33)
	if a.Is4() {
		h := make([]byte, 40)
		h[0], h[8], h[9] = 0x45, 64, 17
		copy(h[16:], a.AsSlice())
		return append(append(b, 8, 0), h...)
	}
	h := make([]byte, 60)
	h[0], h[6], h[7] = 0x60, 17, 64
	copy(h[24:], a.AsSlice())
	return append(append(b, 0x86, 0xdd), h...)
}

func TestVPCGatewayProgram(t *testing.T) {
	f := newFakePorts(t, "eth1", "eth2")
	if err := f.Load(vpcGwMaps, vpcGwPrograms()); err != nil {
		t.Fatal(err)
	}
	own, peer := gwMsgs()
	for m, kv := range vpcGwTables(own, peer, []vpcGwPort{{"eth1", 10}, {"eth2", 0}}, f.Index) {
		for k, v := range kv {
			if err := f.Put(m, []byte(k), v); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, p := range []string{"eth1", "eth2"} {
		if err := f.Attach(0, p); err != nil {
			t.Fatal(err)
		}
	}
	arp := gwFrame(gwPeer, "203.0.113.9")
	arp[13] = 6
	for _, x := range []struct {
		name, port string
		vlan       int
		f          []byte
		want       string
	}{
		{"for the peer's gateway", "eth1", 10, gwFrame(gwPeer, "203.0.113.9"), gwMine},
		{"IPv6", "eth1", 10, gwFrame(gwPeer, "2001:db8:9::9"), gwMine},
		{"untagged", "eth1", -1, gwFrame(gwPeer, "203.0.113.9"), gwMine},
		{"untagged where that has no VLAN", "eth2", -1, gwFrame(gwPeer, "203.0.113.9"), gwPeer},
		{"a priority tag", "eth1", 0x2000, gwFrame(gwPeer, "203.0.113.9"), gwMine},
		{"a priority in the tag", "eth2", 0xa000 | 20, gwFrame(gwPeer, "203.0.113.9"), gwMine},
		{"the peer's virtual address", "eth1", 20, gwFrame(gwVMAC, "203.0.113.9"), gwMine},
		{"the own virtual address", "eth1", 10, gwFrame(gwVMAC, "203.0.113.9"), gwVMAC},
		{"a VLAN this router has no interface in", "eth1", 30, gwFrame(gwPeer, "203.0.113.9"), gwPeer},
		{"to the peer itself", "eth1", 10, gwFrame(gwPeer, "192.0.2.2"), gwPeer},
		{"to the peer itself, IPv6", "eth1", 10, gwFrame(gwPeer, "2001:db8::2"), gwPeer},
		{"to its link-local address", "eth1", 10, gwFrame(gwPeer, "fe80::2"), gwPeer},
		{"ARP", "eth1", 10, arp, gwPeer},
		{"another host", "eth1", 10, gwFrame(gwOther, "203.0.113.9"), gwOther},
		{"cut short", "eth1", 10, gwFrame(gwPeer, "2001:db8:9::9")[:30], gwPeer},
	} {
		out, ok, _ := f.run(x.port, false, tcFrame{b: bytes.Clone(x.f), vlan: x.vlan})
		if got := net.HardwareAddr(out.b[:6]).String(); !ok || got != x.want || !bytes.Equal(out.b[6:], x.f[6:]) {
			t.Errorf("%s: passed %v, to %s, want %s", x.name, ok, got, x.want)
		}
	}
}

func TestVPCGatewayMessage(t *testing.T) {
	_, ok := gwMsgs()
	if err := ok.check(); err != nil {
		t.Error(err)
	}
	for _, g := range []vpcGateway{{VLAN: 0, MAC: gwPeer}, {VLAN: 4095, MAC: gwPeer}, {VLAN: 1, MAC: "01:00:00:00:00:01"}, {VLAN: 1, MAC: "x"}, {VLAN: 1, MAC: "02:00:00:00:00:00:00:01"}} {
		if (&vpcGatewayMsg{Own: []vpcGateway{g}}).check() == nil {
			t.Errorf("%+v was taken", g)
		}
	}
}

func TestVPCGatewayPorts(t *testing.T) {
	c := mustIOS(t, strings.Replace(vpcTestConfig, " key vpcsecret1\n", " key vpcsecret1\n peer-gateway\n", 1))
	p, idle := planVPC(c)
	got := map[string]int{}
	for _, x := range p.GwPorts {
		got[x.Name] = x.PVID
	}
	if idle != "" || len(got) != 2 || got["eth4"] != 10 || got["po1"] != 1 {
		t.Errorf("%q %v", idle, p.GwPorts)
	}
}

// The worker: nothing is touched before the other router has spoken, what it said stays
// when it is gone, and "no peer-gateway" takes the classifier away.
func TestVPCGatewayWorker(t *testing.T) {
	f := newFakePorts(t, "eth4", "po1")
	old, _ := f.open() // of the run before
	if err := old.Load(vpcGwMaps, vpcGwPrograms()); err != nil {
		t.Fatal(err)
	}
	_ = old.Attach(0, "po1")
	at := func(port string) *tcLoaded { return f.on[tcAt{port, "bgpr_vpc_gw", false}] }
	before := at("po1")
	c := mustIOS(t, strings.Replace(vpcTestConfig, " key vpcsecret1\n", " key vpcsecret1\n peer-gateway\n", 1))
	p, _ := planVPC(c)
	own, peer := gwMsgs()
	x := newVPCRuntime(p, nil, 1, [6]byte{2, 0, 0, 0, 0, 1}, slog.Default())
	x.own, x.openTC = func() *vpcGatewayMsg { return own }, f.open
	w := vpcGwWorker{tables: [3]tcTable{{m: vpcGwMACs}, {m: vpcGwPVID}, {m: vpcGwAddrs}}}
	turn := func() {
		t.Helper()
		if err := w.step(x); err != nil {
			t.Fatal(err)
		}
	}
	turn()
	if at("po1") != before || at("eth4") != nil {
		t.Fatalf("changed before the other router spoke: %v", f.attached())
	}
	x.core.gateway = peer
	turn()
	if len(f.on) != 2 || at("po1") == before {
		t.Fatalf("attached: %v", f.attached())
	}
	out, _, _ := f.run("po1", false, tcFrame{b: gwFrame(gwPeer, "203.0.113.9"), vlan: 10})
	if net.HardwareAddr(out.b[:6]).String() != gwMine {
		t.Error("the address was not rewritten")
	}
	p.PeerGateway, p.GwPorts = false, nil
	x.plan = p
	turn()
	if len(f.on) != 0 {
		t.Errorf("still attached: %v", f.attached())
	}
}

func TestVPCTrack(t *testing.T) {
	t.Parallel()
	w := vsUp(t, 21)
	uses := func(a, b bool) func() bool {
		return func() bool {
			return w.a.uses(1) == a && w.a.uses(2) == a && w.b.uses(1) == b && w.b.uses(2) == b
		}
	}
	w.a.track(true) // of the primary
	w.until(3*time.Second, "A leaves the vPCs to B", uses(false, true))
	w.legs["B1"], w.legs["B2"] = false, false
	w.until(10*time.Second, "A takes them back when B has none", uses(true, false))
	w.legs["B1"], w.legs["B2"] = true, true
	w.until(15*time.Second, "B again", uses(false, true))
	w.b.track(true)
	w.until(15*time.Second, "both, when both have lost it", uses(true, true))
	w.a.track(false)
	w.until(5*time.Second, "A alone", uses(true, false))
	w.b.track(false)
	w.until(15*time.Second, "both", func() bool { return w.settled() == "" })
	// both lose it at the same time: nothing happens
	w.a.track(true)
	w.b.track(true)
	for range 1000 {
		w.step()
		if !uses(true, true)() {
			t.Fatal("a leg closed\n" + w.dump())
		}
	}
	w.a.track(false)
	w.b.track(false)
	w.run(time.Second)
	// the one that is left keeps them
	w.a.track(true)
	w.until(3*time.Second, "A leaves", uses(false, true))
	w.b.kill()
	w.b.on = false
	w.until(time.Minute, "A carries on alone", func() bool { return w.a.uses(1) && w.a.uses(2) })
	w.ok()
}

func TestTrackDown(t *testing.T) {
	tr := &Tracker{tracks: map[int]*trackObj{
		1: {up: true}, 2: {}, 3: {unknown: true}, 4: {pending: true},
		5: {cfg: TrackConfig{Type: "ip-sla"}, slaCode: slaUnknown}, 6: {cfg: TrackConfig{Type: "ip-sla"}, slaCode: "Timeout"},
	}}
	for id, want := range map[int]bool{1: false, 2: true, 3: false, 4: false, 5: false, 6: true, 7: false} {
		if tr.Down(id) != want {
			t.Errorf("track %d: %v", id, !want)
		}
	}
}
