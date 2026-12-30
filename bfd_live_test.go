package main

import (
	"net/netip"
	"strings"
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

// With default timers a neighbor gives this router up after 900 ms. It must outlast a pause
// of three seconds, and the session must go on although its client comes much later.
func TestLiveBFDPause(t *testing.T) {
	defer func(d time.Duration) { liveBFDCalm = d }(liveBFDCalm)
	liveBFDCalm = time.Second
	w := newBFDWire()
	old := w.node(t, "10.0.0.1", BFDConfig{})
	b := w.node(t, "10.0.0.2", BFDConfig{Peers: []BFDPeerConf{{Address: "10.0.0.1"}}})
	peer := ip("10.0.0.2")
	old.Watch(peer, netip.Addr{}, "", false, "", func(bool) {})
	at := func() *bfdSession { return liveBFDSessionOf(b) }
	waitFor(t, 20*time.Second, "the session with its usual timers", func() bool {
		s := at()
		return s.state == bfdUp && s.detectTime() == 900*time.Millisecond
	})
	downs := at().downCount
	if risks := old.liveSlow(); len(risks) > 0 {
		t.Fatalf("the neighbor confirms, but: %v", risks)
	}
	if d := at().detectTime(); d < liveBFDDetect {
		t.Fatalf("the neighbor waits only %v", d)
	}
	// nothing reaches the old process any more; what is on its way has arrived
	w.mu.Lock()
	delete(w.mgrs, ip("10.0.0.1"))
	w.mu.Unlock()
	arrived := make(chan struct{})
	w.q <- func() { close(arrived) }
	<-arrived
	h := old.handOver()
	if len(h) != 1 || !h[0].Slow || !h[0].Client {
		t.Fatalf("handed over: %+v", h)
	}
	time.Sleep(3 * time.Second)
	setLiveBFD(h)
	next := w.node(t, "10.0.0.1", BFDConfig{})
	waitFor(t, 20*time.Second, "the usual timers in the new process", func() bool { return at().detectTime() == 900*time.Millisecond })
	time.Sleep(1500 * time.Millisecond) // it really sends at that rate, without a client
	if s := at(); s.state != bfdUp || s.downCount != downs {
		t.Fatalf("the neighbor saw this router go down: state %d, %d times", s.state, s.downCount-downs)
	}
	cancel, up := next.watch(peer, netip.Addr{}, "", false, "", func(bool) {})
	if n := liveBFDSessionOf(next); !up || !n.adopted.IsZero() || n.myDisc != h[0].My {
		t.Errorf("the client finds another session: up %v, %+v", up, n)
	}
	cancel()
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

// Which neighbors are asked for patience, how, and who is reported.
func TestLiveBFDSlow(t *testing.T) {
	defer func(d time.Duration) { liveBFDWait = d }(liveBFDWait)
	liveBFDWait = 50 * time.Millisecond
	for name, c := range map[string]struct {
		minRx         uint32 // the neighbor's
		demand, final bool
		polling       bool // an earlier Poll Sequence without an answer
		risk          string
		adv, op       uint32
	}{
		"confirms":                {minRx: 300000, final: true, adv: 3333334, op: 3333334},
		"silent":                  {minRx: 300000, risk: "does not confirm", adv: 3333334, op: 300000},
		"silent for longer":       {minRx: 300000, polling: true, risk: "does not answer", adv: 300000, op: 300000},
		"slow by itself":          {minRx: 5000000, adv: 300000, op: 300000},
		"wants no packets":        {minRx: 0, adv: 300000, op: 300000},
		"decides itself (demand)": {minRx: 300000, demand: true, risk: "demand mode", adv: 300000, op: 300000},
	} {
		b, sent := liveBFDNode()
		b.mu.Lock()
		s := b.newSession(bfdKey{peer: ip("192.0.2.2"), iface: "eth0"}, 3, 300000, 300000, false, false)
		s.state, s.remoteState, s.remoteDisc, s.remoteMult, s.remoteMinRx, s.remoteDesiredTx = bfdUp, bfdUp, 77, 3, c.minRx, 300000
		s.advTx, s.opTx, s.remoteDemand, s.polling = 300000, 300000, c.demand, c.polling
		b.mu.Unlock()
		if c.final {
			time.AfterFunc(10*time.Millisecond, func() {
				b.receive((&bfdPacket{Version: 1, State: bfdUp, Final: true, DetectMult: 3, MyDisc: 77, YourDisc: s.myDisc,
					DesiredMinTx: 300000, RequiredMinRx: c.minRx}).encode(), ip("192.0.2.2"), false, 255)
			})
		}
		risks := strings.Join(b.liveSlow(), "\n")
		if (c.risk == "") != (risks == "") || !strings.Contains(risks, c.risk) {
			t.Errorf("%s: %q", name, risks)
		}
		b.mu.Lock()
		if s.advTx != c.adv || s.opTx != c.op {
			t.Errorf("%s: announces %d, sends every %d", name, s.advTx, s.opTx)
		}
		if asked := c.adv != 300000; asked != (len(*sent) > 0) || asked && (!(*sent)[0].Poll || (*sent)[0].DesiredMinTx != c.adv) {
			t.Errorf("%s: sent %+v", name, *sent)
		}
		b.mu.Unlock()
		// no handover: everything is as before
		b.mu.Lock()
		s.detectAt, s.remoteDemand = time.Time{}, false
		b.mu.Unlock()
		b.tick(time.Now().Add(liveBFDHold + time.Second))
		b.mu.Lock()
		if s.advTx != 300000 || s.opTx != 300000 || !s.slowUntil.IsZero() {
			t.Errorf("%s: afterwards it announces %d and sends every %d", name, s.advTx, s.opTx)
		}
		b.mu.Unlock()
		if h := b.handOver(); len(h) != 1 || h[0].Slow {
			t.Errorf("%s: handed over %+v", name, h)
		}
	}
}

// A session whose client never comes back ends without looking like a failure; one whose
// client wants another profile gets it.
func TestLiveBFDAdopted(t *testing.T) {
	now := time.Now()
	mk := func() (*BFD, *bfdSession, *[]*bfdPacket) {
		setLiveBFD([]liveBFDSession{{Peer: "192.0.2.2", Iface: "eth0", My: 5, Remote: 77, Mult: 3, MinRx: 300000, Tx: 300000,
			AdvTx: 300000, Client: true}, {Peer: "192.0.2.3", Iface: "eth0", My: 6, Remote: 78, Mult: 3, MinRx: 300000, Tx: 300000, AdvTx: 300000}})
		b, sent := liveBFDNode()
		b.mu.Lock()
		defer b.mu.Unlock()
		b.adoptLive(now)
		s := b.byDisc[5]
		if len(b.sessions) != 1 || s == nil || s.state != bfdUp {
			t.Fatalf("%d sessions, the client's: %+v", len(b.sessions), s)
		}
		s.detectAt = time.Time{} // the neighbor is heard
		return b, s, sent
	}
	defer setLiveBFD(nil)
	b, _, sent := mk()
	b.tick(now.Add(liveBFDKeep - time.Second))
	if len(b.sessions) != 1 {
		t.Fatal("ended too early")
	}
	b.tick(now.Add(liveBFDKeep + time.Second))
	if l := *sent; len(b.sessions) != 0 || len(l) == 0 || l[len(l)-1].State != bfdAdminDown {
		t.Errorf("%d sessions left, sent %+v", len(b.sessions), l)
	}
	b, s, _ := mk()
	cancel := b.Watch(ip("192.0.2.2"), netip.Addr{}, "eth0", false, "fast", func(bool) { t.Error("the client is told of a change") })
	b.tick(now.Add(liveBFDKeep + time.Second))
	if len(b.sessions) != 1 || s.cfgTx != 100000 || s.state != bfdUp {
		t.Errorf("%d sessions, sending every %d, state %d", len(b.sessions), s.cfgTx, s.state)
	}
	cancel()
	if len(b.sessions) != 0 {
		t.Error("the session stays without its client")
	}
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
