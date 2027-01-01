package main

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// bfdSet puts every session of b into a state and tells its clients, as receive and tick do.
// cpi is the peer's C bit, remote the state in its last packet.
func bfdSet(b *BFD, st uint8, cpi bool, remote uint8) {
	b.mu.Lock()
	var notes []func()
	for _, s := range b.sessions {
		s.remoteCPI, s.remoteState = cpi, remote
		notes = append(notes, b.setState(s, st, 0, time.Now())...)
	}
	b.mu.Unlock()
	runAll(notes)
}

// bfdOn gives a running instance BFD sessions, which are up.
func bfdOnOSPF(t *testing.T, o *OSPF) *BFD {
	b, _ := liveBFDNode()
	o.mu.Lock()
	o.bfd = b
	for _, i := range o.ifaces {
		i.cfg.BFD = true
		for _, n := range i.nbrs {
			o.bfdSync(n)
		}
	}
	o.mu.Unlock()
	return bfdOneUp(t, b)
}

func bfdOnOSPF6(t *testing.T, o *OSPF6) *BFD {
	b, _ := liveBFDNode()
	o.mu.Lock()
	o.bfd = b
	for _, i := range o.ifaces {
		i.cfg.BFD = true
		for _, n := range i.nbrs {
			o.bfdSync(n)
		}
	}
	o.mu.Unlock()
	return bfdOneUp(t, b)
}

func bfdOneUp(t *testing.T, b *BFD) *BFD {
	t.Helper()
	b.mu.Lock()
	n := len(b.sessions)
	b.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d BFD sessions", n)
	}
	bfdSet(b, bfdUp, false, bfdUp)
	return b
}

// The peer's C bit is kept from each packet.
func TestBFDControlPlaneIndependent(t *testing.T) {
	b, _ := liveBFDNode()
	peer := ip("192.0.2.2")
	stop := b.Watch(peer, netip.Addr{}, "eth0", false, "", func(bool) {})
	defer stop()
	failed := func() bool { return b.failedWithout(peer, netip.Addr{}, "eth0", false) }
	if failed() {
		t.Error("nothing was received")
	}
	for _, c := range []struct {
		state uint8
		cpi   bool
		want  bool
	}{{bfdDown, true, true}, {bfdUp, true, true}, {bfdAdminDown, true, false}, {bfdUp, false, false}, {bfdDown, false, false}} {
		b.mu.Lock()
		var disc uint32
		for _, s := range b.sessions {
			disc = s.myDisc
		}
		b.mu.Unlock()
		b.receive((&bfdPacket{Version: 1, State: c.state, CPI: c.cpi, DetectMult: 3, MyDisc: 77, YourDisc: disc,
			DesiredMinTx: 300000, RequiredMinRx: 300000}).encode(), peer, false, 255)
		if got := failed(); got != c.want {
			t.Errorf("%s, C bit %v: %v", bfdStateName(c.state), c.cpi, got)
		}
	}
	if b.failedWithout(ip("192.0.2.3"), netip.Addr{}, "eth0", false) {
		t.Error("no session")
	}
}

// helped is a neighbor that OSPFv2 or OSPFv3 helps restart.
type helped struct {
	bfd    *BFD
	state  func() (st int, helper bool)
	expire func()        // the grace period is over
	flush  func()        // the grace LSA is flushed
	again  func()        // the databases are exchanged again
	clear  func()        // clear ip ospf neighbor
	dead   func() []bool // what the RIB was told: is the neighbor marked as failed?
}

func deadNeighbor(m *MainRIB) func() []bool {
	return func() (out []bool) {
		m.mu.Lock()
		defer m.mu.Unlock()
		for range m.deadNb {
			out = append(out, true)
		}
		return
	}
}

var nbrAgain = []int{nbrExStart, nbrExchange, nbrLoading, nbrFull}

func helpedOSPF(t *testing.T, help bool) helped {
	l := newOSPFLab(t)
	o := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.1/24", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.0.2/24", cost: 10}, labIf{addr: "10.2.2.2/32", loop: true})
	ospfWantRoute(t, o, "10.2.2.2/32", 10)
	eventually(t, 10*time.Second, "full", func() bool { return ospfFull(o) == 1 && ospfFull(r2) == 1 })
	h := helped{bfd: bfdOnOSPF(t, o), dead: deadNeighbor(o.mrib)}
	if help {
		r2.graceStop(time.Minute, graceReasonRestart, time.Second)
		eventually(t, 5*time.Second, "help", func() bool { return o.Status().GR.Helping == 1 })
	}
	l.setDown("r2-a", true) // silent, for less than the dead interval
	o.mu.Lock()
	defer o.mu.Unlock()
	n := o.ifaces[0].nbrs[ip("10.0.0.2")]
	n.last = time.Now()
	locked := func(f func()) func() { return func() { o.mu.Lock(); defer o.mu.Unlock(); f() } }
	h.state = func() (int, bool) { o.mu.Lock(); defer o.mu.Unlock(); return n.state, n.helper }
	h.expire = locked(func() { n.last, n.helperUntil = time.Now(), time.Now().Add(-time.Second); o.timers() })
	h.flush = locked(func() {
		n.last = time.Now()
		g := &ospfLSA{lsaKey: lsaKey{Type: lsaOpaqueLink, ID: graceOpaqueID, Adv: n.rid}, at: time.Now()}
		g.raw = append(make([]byte, 20), graceBody(time.Minute, 1, n.addr)...)
		g.raw[0], g.raw[1] = maxAge>>8, maxAge&0xff
		o.graceReceived(n, g)
	})
	h.again = locked(func() {
		for _, s := range nbrAgain {
			o.setNbrState(n, s)
		}
	})
	h.clear = func() { o.ClearNeighbors(netip.Addr{}) }
	return h
}

func helpedOSPF6(t *testing.T, help bool) helped {
	l := newOSPF6Lab(t)
	o := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10},
		labIf6{addr: "2001:db8:2::2/128", loop: true})
	ospf6WantRoute(t, o, "2001:db8:2::2/128", 10)
	eventually(t, 10*time.Second, "full", func() bool { return ospf6Full(o) == 1 && ospf6Full(r2) == 1 })
	h := helped{bfd: bfdOnOSPF6(t, o), dead: deadNeighbor(o.mrib)}
	if help {
		r2.graceStop(time.Minute, graceReasonRestart, time.Second)
		eventually(t, 5*time.Second, "help", func() bool { return o.Status().GR.Helping == 1 })
	}
	l.setDown("r2-a", true)
	o.mu.Lock()
	defer o.mu.Unlock()
	var n *ospf6Nbr
	for _, n = range o.ifaces[0].nbrs {
	}
	n.last = time.Now()
	locked := func(f func()) func() { return func() { o.mu.Lock(); defer o.mu.Unlock(); f() } }
	h.state = func() (int, bool) { o.mu.Lock(); defer o.mu.Unlock(); return n.state, n.helper }
	h.expire = locked(func() { n.last, n.helperUntil = time.Now(), time.Now().Add(-time.Second); o.timers() })
	h.flush = locked(func() {
		n.last = time.Now()
		g := &lsa6{lsa6Key: lsa6Key{Type: lsa6Grace, Adv: n.rid}, at: time.Now()}
		g.raw = append(make([]byte, 20), graceBody(time.Minute, 1, netip.Addr{})...)
		g.raw[0], g.raw[1] = ospf6MaxLSAAge>>8, ospf6MaxLSAAge&0xff
		o.graceReceived6(n, g)
	})
	h.again = locked(func() {
		for _, s := range nbrAgain {
			o.setNbrState(n, s)
		}
	})
	h.clear = func() { o.ClearNeighbors("", "") }
	return h
}

// What a BFD session that goes down means for a neighbor that restarts gracefully (RFC 3623
// 3.2, RFC 5882 4.3): nothing while it is helped, unless its BFD runs without its control
// plane. Whatever ends the adjacency ends the help: a neighbor that is down and helped would
// be neither listed in our hellos nor heard.
func TestOSPFHelperAndBFD(t *testing.T) {
	t.Parallel()
	for name, mk := range map[string]func(*testing.T, bool) helped{"OSPFv2": helpedOSPF, "OSPFv3": helpedOSPF6} {
		for _, c := range []struct {
			name   string
			noHelp bool
			do     func(h helped)
			full   bool
			helper bool
			dead   bool // and fast reroute is told
		}{
			{"its BFD ends with it", false, func(h helped) { bfdSet(h.bfd, bfdDown, false, bfdUp) }, true, true, false},
			{"it has not begun again when the time is over", false, func(h helped) { bfdSet(h.bfd, bfdDown, false, bfdUp); h.expire() }, false, false, false},
			{"its BFD is back when the time is over", false, func(h helped) {
				bfdSet(h.bfd, bfdDown, false, bfdUp)
				bfdSet(h.bfd, bfdUp, false, bfdUp)
				h.expire()
			}, true, false, false},
			{"it has begun again when the time is over", false, func(h helped) { bfdSet(h.bfd, bfdDown, false, bfdUp); h.again(); h.expire() }, true, false, false},
			{"it says that it is done", false, func(h helped) { bfdSet(h.bfd, bfdDown, false, bfdUp); h.again(); h.flush() }, true, false, false},
			{"its BFD goes on without it, and ends", false, func(h helped) { bfdSet(h.bfd, bfdDown, true, bfdUp) }, false, false, true},
			{"such a BFD is switched off", false, func(h helped) { bfdSet(h.bfd, bfdDown, true, bfdAdminDown) }, true, true, false},
			{"BFD ends when it is back", false, func(h helped) { h.flush(); bfdSet(h.bfd, bfdDown, false, bfdUp) }, false, false, true},
			{"no restart", true, func(h helped) { bfdSet(h.bfd, bfdDown, false, bfdUp) }, false, false, true},
			{"cleared", false, func(h helped) { h.clear() }, false, false, false},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				t.Parallel()
				h := mk(t, !c.noHelp)
				if st, helper := h.state(); st != nbrFull || helper == c.noHelp {
					t.Fatalf("before: %s, helped %v", nbrStateNames[st], helper)
				}
				c.do(h)
				st, helper := h.state()
				if (st == nbrFull) != c.full || !c.full && st != nbrDown || helper != c.helper {
					t.Errorf("%s, helped %v", nbrStateNames[st], helper)
				}
				if dead := len(h.dead()) > 0; dead != c.dead {
					t.Errorf("fast reroute was told of a failure: %v", dead)
				}
			})
		}
	}
}

// The same for IS-IS, where the help is a part of the adjacency and lasts for its hold time.
func TestISISHelperAndBFD(t *testing.T) {
	t.Parallel()
	for _, cpi := range []bool{false, true} {
		t.Run(map[bool]string{false: "its BFD ends with it", true: "its BFD goes on without it, and ends"}[cpi], func(t *testing.T) {
			t.Parallel()
			g := newGRRig(t, "", true)
			s := g.r1.s
			b, _ := liveBFDNode()
			s.mu.Lock()
			s.bfd = b
			for _, c := range s.circuits {
				c.cfg.BFD = true
				for _, a := range c.adjs {
					s.bfdSync(c, a)
				}
			}
			s.mu.Unlock()
			bfdOneUp(t, b)
			var failed atomic.Bool
			g.r1.rib.OnFailure(func() { failed.Store(true) })
			if g.r2.s.graceStop(30*time.Second, 1, time.Second) == 0 {
				t.Fatal("no neighbor told")
			}
			g.stop()
			if err := within(5*time.Second, "help", func() bool { return s.Status().GR.Helping == 1 }); err != nil {
				t.Fatal(err)
			}
			bfdSet(b, bfdDown, cpi, bfdUp)
			up := 0
			for _, a := range s.Status().Adjacency {
				if a.State == "Up" {
					up++
				}
			}
			if want := map[bool]int{false: 1, true: 0}[cpi]; up != want || failed.Load() != cpi {
				t.Errorf("%d adjacencies, a failure reported: %v", up, failed.Load())
			}
		})
	}
}
