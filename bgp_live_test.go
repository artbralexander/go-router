package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// liveHand is a speaker whose session with a neighbor goes to further speakers, as a live
// upgrade does it. The neighbor must never see the session end.
type liveHand struct {
	t      *testing.T
	cur    *BGP // the speaker of now
	rib    *MainRIB
	nbr    *BGP
	nbrRIB *MainRIB
	est    *session // at the neighbor
	log    *syncBuffer
}

const liveHandHold = 30 // not what the tests are about: a busy machine must not end the session

func (p *liveHand) speaker(c *BGPConfig, id string, m *MainRIB, prepare func(*BGP)) *BGP {
	p.t.Helper()
	b, err := newBGP(c, ip(id), m)
	if err != nil {
		p.t.Fatal(err)
	}
	b.log = slog.New(slog.NewTextHandler(p.log, nil))
	if prepare != nil {
		prepare(b)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.t.Cleanup(cancel)
	go b.Run(ctx)
	return b
}

// newLiveHand starts a speaker with configuration c, which gets its listening address, and
// a neighbor 127.0.0.2 in AS 65002 that connects to it and announces 10.20.0.0/16.
func newLiveHand(t *testing.T, c *BGPConfig) *liveHand {
	t.Helper()
	p := &liveHand{t: t, rib: loopRIB(), nbrRIB: loopRIB(), log: &syncBuffer{}}
	port := freePort(t, "127.0.0.1")
	c.ASN, c.Listen, c.HoldTime, c.ConnectRetry = 65001, "127.0.0.1:"+strconv.Itoa(port), liveHandHold, 1
	p.cur = p.speaker(c, "1.1.1.1", p.rib, nil)
	p.nbr = p.speaker(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(freePort(t, "127.0.0.2")), HoldTime: liveHandHold, ConnectRetry: 1,
		Networks:  []string{"10.20.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Port: port, LocalAddress: "127.0.0.2"}}}, "2.2.2.2", p.nbrRIB, nil)
	waitFor(t, 20*time.Second, "the first session", func() bool {
		p.est = p.nbrSession()
		return p.est != nil && selected(p.rib, "10.20.0.0/16") != nil
	})
	return p
}

func (p *liveHand) nbrSession() *session {
	x := p.nbr.peerAt(ip("127.0.0.1"))
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.est
}

func (p *liveHand) same() {
	p.t.Helper()
	if p.nbrSession() != p.est {
		p.t.Fatalf("the neighbor lost its session\n%s", p.log.String())
	}
}

func (p *liveHand) session() *session {
	x := p.cur.peerAt(ip("127.0.0.2"))
	if x == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.est
}

// replace hands the session to a speaker with configuration c.
func (p *liveHand) replace(c *BGPConfig, prepare func(*BGP)) {
	p.t.Helper()
	l := p.cur.handOver()
	if len(l) != 1 {
		p.t.Fatalf("%d sessions handed over\n%s", len(l), p.log.String())
	}
	p.cur.lis.close("")
	conn := l[0].conn
	j, err := json.Marshal(l)
	var got []liveSession
	if err != nil || json.Unmarshal(j, &got) != nil {
		p.t.Fatal(err)
	}
	got[0].conn = conn
	setLiveBGP(got)
	p.t.Cleanup(func() { liveBGP.Store(nil) })
	c.ASN, c.Listen, c.HoldTime, c.ConnectRetry = 65001, p.cur.cfg.Listen, orInt(c.HoldTime, liveHandHold), 1
	p.rib = loopRIB()
	p.cur = p.speaker(c, "1.1.1.1", p.rib, prepare)
}

func liveNeighbor() []NeighborConfig {
	return []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Passive: true}}
}

func liveQuietFor(t *testing.T, d time.Duration) {
	old := liveQuiet
	liveQuiet = d
	t.Cleanup(func() { liveQuiet = old })
}

// Long-lived graceful restart: a new process that found no BGP routes in the kernel says so
// in its OPEN. The session goes on all the same.
func TestLiveBGPLongLived(t *testing.T) {
	liveQuietFor(t, 500*time.Millisecond)
	conf := func() *BGPConfig {
		return &BGPConfig{GracefulRestart: true, LLGRStaleTime: 3600, Networks: []string{"10.10.0.0/16"}, Neighbors: liveNeighbor()}
	}
	p := newLiveHand(t, conf())
	first := p.session().sentOpen
	c := conf()
	p.replace(c, func(b *BGP) {
		g := newGRRestart(&Config{BGP: c}, true, nil, nil)
		t.Cleanup(func() { g.stop(false) })
		g.join(b)
		g.seal()
		o, _ := (&session{peer: b.peerAt(ip("127.0.0.2"))}).ourOpen()
		if string(encodeOpen(o)) == string(first) {
			t.Fatal("both processes send the same OPEN: this test proves nothing")
		}
	})
	waitFor(t, 20*time.Second, "the session in the new process", func() bool { return p.session() != nil })
	waitFor(t, 20*time.Second, "the neighbor's route", func() bool { return selected(p.rib, "10.20.0.0/16") != nil })
	p.same()
}

// A session whose settings changed while it was up cannot go on: the command says so
// before, and the new process says so when it finds out.
func TestLiveBGPSettingsChanged(t *testing.T) {
	p := newLiveHand(t, &BGPConfig{Neighbors: liveNeighbor()})
	s := p.session()
	if why := s.liveAble(); why != "" {
		t.Fatalf("a session without changes: %s", why)
	}
	s.peer.cfg.HoldTime = 10
	if why := s.liveAble(); !strings.Contains(why, "settings changed") {
		t.Errorf("another hold time: %q", why)
	}
	s.peer.cfg.HoldTime = 0
	p.replace(&BGPConfig{HoldTime: 10, Neighbors: liveNeighbor()}, nil)
	waitFor(t, 20*time.Second, "a warning", func() bool {
		return strings.Contains(p.log.String(), "level=WARN msg=\"live upgrade: the session of the previous process does not go on")
	})
}

// The neighbor comes from a listen range: its session goes on too, and the routes of
// before stay in the kernel until its routes are here.
func TestLiveBGPListenRange(t *testing.T) {
	liveQuietFor(t, 500*time.Millisecond)
	conf := func(nets ...string) *BGPConfig {
		return &BGPConfig{Networks: nets, PeerGroups: map[string]NeighborConfig{"G": {RemoteAS: 65002}},
			ListenRanges: []ListenRange{{Prefix: "127.0.0.0/8", PeerGroup: "G"}}}
	}
	p := newLiveHand(t, conf("10.10.0.0/16", "10.11.0.0/16"))
	waitFor(t, 20*time.Second, "the first routes", func() bool { return selected(p.nbrRIB, "10.11.0.0/16") != nil })
	k := &recordDeletes{}
	c := conf("10.10.0.0/16")
	var g *grRestart
	routed := false // when the wait was over
	p.replace(c, func(b *BGP) {
		g = newGRRestart(&Config{BGP: c}, true, []grKey{{254, pfx("10.20.0.0/16")}}, func(x grKey) error {
			routed = selected(b.mrib, "10.20.0.0/16") != nil
			return k.fn(x)
		})
		t.Cleanup(func() { g.stop(false) })
		g.join(b)
		g.seal()
	})
	waitFor(t, 20*time.Second, "the session in the new process", func() bool { return p.session() != nil })
	waitFor(t, 20*time.Second, "the end of the wait", func() bool { return g.status().Converged })
	if len(k.list()) != 1 || !routed { // no FIB here, so that the route counts as not written again
		t.Errorf("deleted %v from the kernel, neighbor's route known then: %v", k.list(), routed)
	}
	waitFor(t, 20*time.Second, "the old route to go", func() bool { return selected(p.nbrRIB, "10.11.0.0/16") == nil })
	if selected(p.nbrRIB, "10.10.0.0/16") == nil {
		t.Error("the route that stays went")
	}
	p.same()
}

// A dynamic neighbor is waited for only while the session of the previous process is there.
func TestLiveBGPListenRangeWait(t *testing.T) {
	for _, live := range []bool{true, false} {
		b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
		b.cfg.ListenRanges = []ListenRange{{Prefix: "127.0.0.0/8", PeerGroup: "G"}}
		b.peers = map[netip.Addr]*Peer{se.peer.addr: se.peer}
		se.peer.dynamic = "127.0.0.0/8"
		se.peer.live.Store(live)
		b.mu.Lock()
		b.grWait = true
		b.grCheckLocked()
		wait := b.grWait
		b.mu.Unlock()
		if wait != live {
			t.Errorf("session handed over %v: waits %v", live, wait)
		}
	}
}

// The routes of a VRF come from the main instance and the other way round, so nothing is
// withdrawn before each instance has its neighbors' routes.
func TestLiveBGPWaitsForOtherInstances(t *testing.T) {
	liveQuietFor(t, 500*time.Millisecond)
	p := newLiveHand(t, &BGPConfig{Networks: []string{"10.10.0.0/16", "10.11.0.0/16"}, Neighbors: liveNeighbor()})
	waitFor(t, 20*time.Second, "the first routes", func() bool { return selected(p.nbrRIB, "10.11.0.0/16") != nil })
	vrf, _, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	c := &BGPConfig{Networks: []string{"10.10.0.0/16"}, Neighbors: liveNeighbor()}
	p.replace(c, func(b *BGP) {
		g := newGRRestart(&Config{BGP: c}, true, nil, nil)
		t.Cleanup(func() { g.stop(false) })
		g.join(b)
		g.join(vrf) // its neighbor is slow
	})
	waitFor(t, 20*time.Second, "the instance's own wait to end", func() bool {
		p.cur.mu.Lock()
		defer p.cur.mu.Unlock()
		return !p.cur.grWait
	})
	time.Sleep(4 * liveQuiet)
	if s := p.session(); s == nil || selected(p.nbrRIB, "10.11.0.0/16") == nil {
		t.Fatalf("withdrawn while a VRF still learns its routes\n%s", p.log.String())
	}
	// the VRF has them now, and one of them is the route that nobody announced yet
	p.cur.mu.Lock()
	p.cur.setLocal(prefixNLRI(pfx("10.11.0.0/16")), &pathAttrs{Origin: originIGP}, nil)
	p.cur.mu.Unlock()
	vrf.mu.Lock()
	vrf.grEndLocked()
	vrf.mu.Unlock()
	waitFor(t, 20*time.Second, "the session to settle", func() bool {
		s := p.session()
		p.cur.mu.Lock()
		defer p.cur.mu.Unlock()
		return s != nil && s.liveOut == nil
	})
	if selected(p.nbrRIB, "10.11.0.0/16") == nil {
		t.Error("the route was withdrawn although it is there")
	}
	p.same()
}

// Withdrawals that wait for the neighbor when the handover begins must reach it: the new
// process knows nothing of those routes.
func TestLiveBGPQueuedWithdrawals(t *testing.T) {
	liveQuietFor(t, 500*time.Millisecond)
	const n = 20000
	p := newLiveHand(t, &BGPConfig{Networks: []string{"10.10.0.0/16"}, Neighbors: liveNeighbor()})
	at := func(i int) nlri {
		return prefixNLRI(netip.PrefixFrom(netip.AddrFrom4([4]byte{100, byte(i >> 16), byte(i >> 8), byte(i)}), 32))
	}
	b := p.cur
	b.mu.Lock()
	for i := range n {
		b.setLocal(at(i), &pathAttrs{Origin: originIGP}, nil)
	}
	b.mu.Unlock()
	has := func() (have int) {
		p.nbr.mu.Lock()
		defer p.nbr.mu.Unlock()
		for i := range n {
			if d := p.nbr.dests[at(i)]; d != nil && d.best != nil {
				have++
			}
		}
		return have
	}
	waitFor(t, 60*time.Second, "all routes at the neighbor", func() bool { return has() == n })
	s := p.session()
	s.writeMu.Lock() // nothing leaves until the handover has begun
	b.mu.Lock()
	for i := range n {
		b.removePath(at(i), nil)
	}
	b.mu.Unlock()
	if s.queued() < n/2 {
		t.Fatalf("only %d messages wait", s.queued())
	}
	time.AfterFunc(100*time.Millisecond, s.writeMu.Unlock)
	old := liveDrain
	liveDrain = 30 * time.Second // the machine may be busy
	defer func() { liveDrain = old }()
	p.replace(&BGPConfig{Networks: []string{"10.10.0.0/16"}, Neighbors: liveNeighbor()}, nil)
	waitFor(t, 30*time.Second, "the new process to settle", func() bool {
		s := p.session()
		if s == nil {
			return false
		}
		p.cur.mu.Lock()
		defer p.cur.mu.Unlock()
		return s.liveOut == nil
	})
	left := -1
	if !polls(10*time.Second, 50*time.Millisecond, func() bool { left = has(); return left == 0 }) {
		t.Fatalf("%d withdrawn routes stay at the neighbor for ever", left)
	}
	p.same()
}

// What a session has queued decides whether it can be handed over, and nothing is
// exported once the handover has begun.
func TestLiveBGPDrain(t *testing.T) {
	defer func(d time.Duration) { liveDrain = d }(liveDrain)
	liveDrain = 50 * time.Millisecond
	mk := func() *session { return &session{done: make(chan struct{})} }
	empty, waits, lost, closed := mk(), mk(), mk(), mk()
	waits.queue = [][]byte{{1}}
	lost.qfull = true
	closed.queue = [][]byte{{1}}
	close(closed.done)
	done := drained([]*session{empty, waits, lost, closed})
	if !done[empty] || done[waits] || done[lost] || !done[closed] {
		t.Errorf("empty %v, with a message %v, overflowed %v, closed %v", done[empty], done[waits], done[lost], done[closed])
	}

	b, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.sessions[se] = struct{}{}
	n := prefixNLRI(pfx("10.1.0.0/16"))
	b.mu.Lock()
	defer b.mu.Unlock()
	b.setLocal(n, &pathAttrs{Origin: originIGP}, nil)
	_, sent := se.adjOut[n]
	if !sent {
		t.Fatal("not announced")
	}
	q := len(se.queue)
	b.handing = true
	b.removePath(n, nil)
	b.setLocal(prefixNLRI(pfx("10.2.0.0/16")), &pathAttrs{Origin: originIGP}, nil)
	if _, sent := se.adjOut[n]; !sent || len(se.adjOut) != 1 || len(se.queue) != q {
		t.Errorf("exported during the handover: %d routes announced, %d messages more", len(se.adjOut), len(se.queue)-q)
	}
}

// A neighbor that never stops sending must not keep the old announcements alive.
func TestLiveBGPBusyNeighbor(t *testing.T) {
	liveQuietFor(t, 2*time.Second)
	defer func(d time.Duration) { liveLimit = d }(liveLimit)
	liveLimit = 3 * time.Second
	p := newLiveHand(t, &BGPConfig{Networks: []string{"10.10.0.0/16", "10.11.0.0/16"}, Neighbors: liveNeighbor()})
	waitFor(t, 20*time.Second, "the first routes", func() bool { return selected(p.nbrRIB, "10.11.0.0/16") != nil })
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				p.nbr.mu.Lock()
				p.nbr.setLocal(prefixNLRI(pfx("10.99.0.0/16")), &pathAttrs{Origin: originIGP, MED: uint32(i), HasMED: true}, nil)
				p.nbr.mu.Unlock()
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	p.replace(&BGPConfig{Networks: []string{"10.10.0.0/16"}, Neighbors: liveNeighbor()}, nil)
	waitFor(t, 30*time.Second, "the old route to go", func() bool { return selected(p.nbrRIB, "10.11.0.0/16") == nil })
	p.same()
	s := p.session()
	if heard := time.Duration(sinceStart(time.Now()) - s.liveHeard.Load()); heard > liveQuiet {
		t.Fatal(fmt.Sprint("the neighbor was quiet for ", heard, ": this test proves nothing"))
	}
}

// What a process has not settled yet it hands on: the way back from a version that failed.
func TestLiveBGPHandedOnTwice(t *testing.T) {
	liveQuietFor(t, 500*time.Millisecond)
	p := newLiveHand(t, &BGPConfig{Networks: []string{"10.10.0.0/16", "10.11.0.0/16"}, Neighbors: liveNeighbor()})
	waitFor(t, 20*time.Second, "the first routes", func() bool { return selected(p.nbrRIB, "10.11.0.0/16") != nil })
	last := func() *BGPConfig {
		return &BGPConfig{Networks: []string{"10.10.0.0/16"}, Neighbors: liveNeighbor()}
	}
	p.replace(last(), func(b *BGP) { b.grWait = true }) // never settles
	waitFor(t, 20*time.Second, "the session in the second process", func() bool { return p.session() != nil })
	p.replace(last(), nil)
	waitFor(t, 20*time.Second, "the old route to go", func() bool { return selected(p.nbrRIB, "10.11.0.0/16") == nil })
	p.same()
}
