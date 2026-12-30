package main

import (
	"net/netip"
	"testing"
	"time"
)

// liveBFDSessionOf is the only session of b, read with its lock held.
func liveBFDSessionOf(b *BFD) *bfdSession {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, x := range b.sessions {
		c := *x
		return &c
	}
	return &bfdSession{}
}

func liveBFDNode() (*BFD, *[]*bfdPacket) {
	b := newBFD(&BFDConfig{Profiles: []BFDProfile{{Name: "fast", MinTx: 100, MinRx: 100}}})
	b.log = discardLogger()
	var sent []*bfdPacket
	w := &bfdWire{mgrs: map[netip.Addr]*BFD{}, tap: func(d []byte) {
		if p, err := parseBFD(d); err == nil {
			sent = append(sent, p)
		}
	}}
	b.dial = func(peer, _ netip.Addr, _ string, _ bool) (bfdSender, error) {
		return &bfdMemSender{w: w, local: ip("192.0.2.1"), peer: peer}, nil
	}
	return b, &sent
}

// A static route that joins a session which is up already is used, and goes with it.
func TestStaticBFDAlreadyUp(t *testing.T) {
	b, _ := liveBFDNode()
	sr := StaticRoute{Prefix: "10.0.0.0/8", NextHop: "192.0.2.2", BFD: true}
	k := sr.bfdKey()
	b.Watch(k.nh, k.src, "", k.multihop, k.profile, func(bool) {})
	set := func(st uint8) {
		b.mu.Lock()
		var notes []func()
		for _, s := range b.sessions {
			notes = append(notes, b.setState(s, st, 0, time.Now())...)
		}
		b.mu.Unlock()
		runAll(notes)
	}
	set(bfdUp)
	m := newMainRIB(nil)
	testConnected(m, "192.0.2.0/24")
	s := newStaticLinks(m, func(string) (int, bool, string) { return 0, false, "" })
	s.bfd = func() *BFD { return b }
	s.set([]StaticRoute{sr})
	if len(b.sessions) != 1 {
		t.Fatalf("%d BFD sessions: this test proves nothing", len(b.sessions))
	}
	if selected(m, "10.0.0.0/8") == nil {
		t.Fatal("BFD is up, the route is not used")
	}
	set(bfdDown)
	if selected(m, "10.0.0.0/8") != nil {
		t.Fatal("BFD is down, the route stays")
	}
}

// The same for Babel, which must notice the end of a session that was up before.
func TestBabelBFDAlreadyUp(t *testing.T) {
	w := newBabelNet(t, 32)
	a, b := w.node(), w.node()
	w.wire(func(i *BabelIface) { i.BFD = "enable" }, a, b)
	bfd, _ := liveBFDNode()
	w.startAll()
	bfd.Watch(b.ifs[1].LL, a.ifs[1].LL, a.ifs[1].Name, false, "", func(bool) {})
	set := func(st uint8) {
		for _, s := range bfd.sessions {
			runAll(bfd.setState(s, st, 0, time.Now()))
		}
		a.step()
		w.run(time.Second)
	}
	set(bfdUp)
	a.Babel.bfd = bfd
	w.run(10 * time.Second)
	w.want("up")
	if len(bfd.sessions) != 1 {
		t.Fatalf("%d BFD sessions: this test proves nothing", len(bfd.sessions))
	}
	set(bfdDown)
	if a.Status().Neighbors[0].BFD != "down" {
		t.Error("BFD went down, the neighbor stays")
	}
	a.stop()
}
