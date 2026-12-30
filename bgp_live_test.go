package main

import (
	"context"
	"encoding/json"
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
		t.Cleanup(g.stop)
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
		t.Cleanup(g.stop)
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
