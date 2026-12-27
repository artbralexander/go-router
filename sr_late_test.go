package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// stuckLabels is a label table whose writes wait, and which can refuse labels.
type stuckLabels struct {
	*srLFIB
	k      *stall
	refuse func(l uint32) error
}

func (f stuckLabels) Replace(l uint32, p []lfibPath) error {
	f.k.wait()
	if f.refuse != nil {
		if err := f.refuse(l); err != nil {
			return err
		}
	}
	return f.srLFIB.Replace(l, p)
}
func (f stuckLabels) Delete(l uint32) error { f.k.wait(); return f.srLFIB.Delete(l) }

// stuckAccel is a fast path that waits: VPP's when entry is used, else eBPF's maps.
type stuckAccel struct{ k *stall }

func (a stuckAccel) Apply(*mplsAccelPlan)     {}
func (a stuckAccel) Set(uint32, []byte) error { a.k.wait(); return nil }
func (a stuckAccel) Delete(uint32) error      { a.k.wait(); return nil }
func (a stuckAccel) ZeroSlot(uint32)          {}
func (a stuckAccel) Close()                   {}
func (a stuckAccel) Status(map[uint32]uint32, bool) MPLSAccelStatus {
	return MPLSAccelStatus{}
}

type stuckEntryAccel struct{ stuckAccel }

func (a stuckEntryAccel) SetEntry(*mplsFwdEntry) (string, error) { a.k.wait(); return "", nil }

// srViewOf has n remote prefixes with SIDs 1 to n.
func srViewOf(n int) *srView {
	v := srTestView()
	for i := 1; i <= n; i++ {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 32)
		v.Prefixes[p] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", uint32(i), 10)}}
	}
	return v
}

// Whatever takes the labels, and however long it takes: what the protocols call with their
// own lock held returns, and the labels are right afterwards.
func TestSRDoesNotWaitForLabelTable(t *testing.T) {
	for name, mk := range map[string]func(k *stall, f *srLFIB) mplsDataplane{
		"kernel": func(k *stall, f *srLFIB) mplsDataplane { return stuckLabels{f, k, nil} },
		"ebpf": func(k *stall, f *srLFIB) mplsDataplane {
			w := newMPLSFwd()
			dp := w.setLinux(f)
			w.accel, w.plan = stuckAccel{k}, &mplsAccelPlan{Entries: 1000}
			return dp
		},
		"vpp": func(k *stall, f *srLFIB) mplsDataplane {
			w := newMPLSFwd()
			dp := w.setLinux(f)
			w.accel, w.plan = stuckEntryAccel{stuckAccel{k}}, &mplsAccelPlan{Entries: 1000}
			return dp
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			k := newStall(t)
			s, f, _ := testSR(newMainRIB(nil))
			s.dp = mk(k, f)
			asked := newStall(t) // the list of the kernel's labels does not come either
			asked.stick()
			s.stray = func(SRBlock) ([]uint32, error) { asked.wait(); return []uint32{16100, 16500}, nil }
			f.m[16500] = nil
			told := make(chan struct{}, 10)
			s.attach("isis", func() { told <- struct{}{} })
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); s.Run(ctx) }()
			eventually(t, 10*time.Second, "Run", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return !s.started.IsZero() })
			s.mu.Lock()
			s.started = time.Now().Add(-time.Minute)
			s.mu.Unlock()

			k.stick()
			s.configure(testSRParams(), nil, nil)
			key := srAdjKey{"isis", 3, "r2", false}
			most := time.Duration(0)
			for i := 0; i < 300; i++ { // as an IGP does, in the loop of its hellos
				start := time.Now()
				s.adjLabel(key)
				s.publish("isis", srViewOf(i%100+1), map[srAdjKey]bool{key: true})
				s.ldpChanged()
				most = max(most, time.Since(start))
			}
			if most > 2*time.Second {
				t.Errorf("an IGP waited %v for the label table", most)
			}
			eventually(t, 10*time.Second, "somebody asked", func() bool { return k.asked.Load() > 0 && asked.asked.Load() > 0 })
			// what else Run does goes on
			select {
			case <-told:
			case <-time.After(10 * time.Second):
				t.Error("the IGP was not told that segment routing is on")
			}
			eventually(t, 10*time.Second, "labels in the RIB", func() bool { s.mrib.mu.Lock(); defer s.mrib.mu.Unlock(); return s.mrib.labeler != nil })
			s.publish("isis", srViewOf(50), map[srAdjKey]bool{key: true})
			k.release()
			asked.release()
			eventually(t, 20*time.Second, "the last view's labels, and the sweep", func() bool {
				s.kick()
				_, first := f.get(16001)
				_, last := f.get(16050)
				_, more := f.get(16051)
				_, old := f.get(16500)
				return first && last && !more && !old
			})
			k.stick()
			cancel()
			select {
			case <-done:
				t.Error("Run returned with labels in the kernel that others may get now")
			case <-time.After(200 * time.Millisecond):
			}
			k.release()
			<-done
			s.shut()
			if f.mu.Lock(); len(f.m) != 0 {
				t.Errorf("left behind: %v", f.m)
			}
			f.mu.Unlock()
		})
	}
}

// A refusal that comes late counts as an early one: it is shown, and tried again.
func TestSRLateRefusal(t *testing.T) {
	t.Parallel()
	k := newStall(t)
	s, f, _ := testSR(newMainRIB(nil))
	no := errors.New("no such device")
	var ok bool // read and written while nothing is on its way
	s.dp = stuckLabels{f, k, func(l uint32) error {
		if l == 16002 && !ok {
			return no
		}
		return nil
	}}
	s.configure(testSRParams(), nil, nil)
	s.publish("isis", srViewOf(3), nil)
	reason := func(l uint32) string {
		st := &MPLSStatus{Kernel: true}
		s.addMPLSStatus(st)
		for _, e := range st.Forwarding {
			if e.Label == l {
				return e.Reason
			}
		}
		return "no such label"
	}
	k.stick()
	s.syncLFIB(s.res.Load().lfib)
	if r := reason(16002); r != "waiting for the kernel" {
		t.Errorf("on its way: %q", r)
	}
	k.release()
	s.dpw.flush()
	s.syncLFIB(s.res.Load().lfib) // notes it, and tries again
	s.dpw.flush()
	if r := reason(16002); r != no.Error() {
		t.Errorf("refused: %q", r)
	}
	if _, in := f.get(16003); !in || reason(16003) != "" {
		t.Errorf("label 16003: %q", reason(16003))
	}
	ok = true
	s.syncLFIB(s.res.Load().lfib)
	s.dpw.flush()
	s.syncLFIB(s.res.Load().lfib)
	if _, in := f.get(16002); !in || reason(16002) != "" {
		t.Errorf("after it was accepted: %v %q", in, reason(16002))
	}
}

// A label that waits for its removal may have a new owner by then, whose entry stays.
func TestSRLateDeleteSparesNewOwner(t *testing.T) {
	t.Parallel()
	k := newStall(t)
	s, f, a := testSR(newMainRIB(nil))
	w := newMPLSFwd() // the one writer, for LDP too
	s.dp = w.setLinux(stuckLabels{f, k, nil})
	s.configure(testSRParams(), nil, nil)
	key := srAdjKey{"isis", 3, "r2", false}
	l, _ := s.adjLabel(key)
	v := srViewOf(1)
	v.Adjs = []srOwnAdj{{Label: l, Node: "r2", NextHop: ip("10.0.0.2"), Ifindex: 3}}
	s.publish("isis", v, map[srAdjKey]bool{key: true})
	s.syncLFIB(s.res.Load().lfib)
	s.dpw.flush()
	if _, ok := f.get(l); !ok {
		t.Fatal("no adjacency SID")
	}
	k.stick()
	s.detach("isis")
	s.syncLFIB(s.res.Load().lfib)
	a.SetRange(l, l)
	if got, ok := a.Alloc("ldp"); !ok || got != l {
		t.Fatalf("LDP got %d %v, want %d", got, ok, l)
	}
	wrote := make(chan struct{})
	go func() { defer close(wrote); _ = s.dp.Replace(l, []lfibPath{{NextHop: ip("10.0.0.9")}}) }()
	time.Sleep(20 * time.Millisecond) // either order of the two must do
	k.release()
	<-wrote
	s.dpw.flush()
	if p, ok := f.get(l); !ok || p[0].NextHop != ip("10.0.0.9") {
		t.Errorf("LDP's entry: %v %v", p, ok)
	}
}

func TestSRISISOutlivesStuckLabelTable(t *testing.T) {
	t.Parallel()
	n := newISISNet(t)
	r1 := n.srRouter(isisCfg("r1", "0001", "", loopIf("lo"), fastIf("e1")), srLoopMap(map[string]uint32{"192.0.2.1/32": 1}), isisIf{"lo", "", "192.0.2.1/32"}, isisIf{"e1", "l", "10.0.1.1/24"})
	r2 := n.srRouter(isisCfg("r2", "0002", "", loopIf("lo"), fastIf("e1")), srLoopMap(map[string]uint32{"192.0.2.2/32": 2}), isisIf{"lo", "", "192.0.2.2/32"}, isisIf{"e1", "l", "10.0.1.2/24"})
	k := &r1.lfib.kernel
	t.Cleanup(k.release) // before the routers stop
	n.start()
	srTestNet{r1, r2}.mustForward(t, "192.0.2.1/32", "192.0.2.2/32")
	s2 := n.rtrs[1].s
	adj := func() *isisAdj {
		s2.mu.Lock()
		defer s2.mu.Unlock()
		for _, c := range s2.circuits {
			for _, a := range c.adjs {
				if a.state == adjUp {
					return a
				}
			}
		}
		return nil
	}
	before := adj()
	k.stick()
	churnSIDs(r2.sr, "192.0.2.2/32")
	if k.asked.Load() == 0 {
		t.Fatal("nobody asked the stuck label table")
	}
	if before == nil || adj() != before {
		t.Error("r2 lost the adjacency")
	}
	k.release()
	srTestNet{r1, r2}.mustForward(t, "192.0.2.1/32", "192.0.2.2/32")
	if adj() != before {
		t.Error("r2 lost the adjacency afterwards")
	}
}

func TestSROSPFOutlivesStuckLabelTable(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1, _ := l.srRouter("r1", "192.0.2.1", OSPFConfig{}, srLoopMap(map[string]uint32{"192.0.2.1/32": 1}), labIf{addr: "192.0.2.1/32", loop: true}, labIf{seg: "s", addr: "10.0.1.1/24"})
	r2, o2 := l.srRouter("r2", "192.0.2.2", OSPFConfig{}, srLoopMap(map[string]uint32{"192.0.2.2/32": 2}), labIf{addr: "192.0.2.2/32", loop: true}, labIf{seg: "s", addr: "10.0.1.2/24"})
	k := &r1.lfib.kernel
	t.Cleanup(k.release) // before the routers stop
	srTestNet{r1, r2}.mustForward(t, "192.0.2.1/32", "192.0.2.2/32")
	nbr := func() (n *ospfNbr, state int) {
		o2.mu.Lock()
		defer o2.mu.Unlock()
		for _, i := range o2.ifaces {
			for _, n = range i.nbrs {
				return n, n.state
			}
		}
		return nil, 0
	}
	before, _ := nbr()
	k.stick()
	churnSIDs(r2.sr, "192.0.2.2/32")
	if k.asked.Load() == 0 {
		t.Fatal("nobody asked the stuck label table")
	}
	if n, state := nbr(); before == nil || n != before || state != nbrFull {
		t.Errorf("r2 lost the adjacency: state %d", state)
	}
	k.release()
	srTestNet{r1, r2}.mustForward(t, "192.0.2.1/32", "192.0.2.2/32")
	if n, _ := nbr(); n != before {
		t.Error("r2 lost the adjacency afterwards")
	}
}

// churnSIDs gives a prefix one SID after the other for longer than a neighbor waits for
// hellos: each is another label in everybody's table.
func churnSIDs(s *SR, p string) {
	for i := uint32(0); i < 20; i++ {
		s.configure(compileSR(srLoopMap(map[string]uint32{p: 50 + i})), nil, nil)
		time.Sleep(lateHold / 20)
	}
}

// The RIB's repair path is one of the shortest paths' algorithm: a flexible algorithm's
// label for the same prefix must not leave the algorithm's links.
func TestSRRepairSparesFlexAlgo(t *testing.T) {
	t.Parallel()
	p := pfx("192.0.2.2/32")
	v := srTestView()
	repair := &PathNH{Addr: ip("10.0.0.3"), Ifindex: 9}
	v.Prefixes[p] = &srPrefix{Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 2, 10)}, Guard: true, Repair: repair}
	v.Flex = map[uint8]map[netip.Prefix]*srPrefix{128: {p: {Paths: via("10.0.0.2"), Adverts: []srAdvert{srAd("r2", 82, 10)}, Guard: true, Repair: repair}}}
	res := srCompute(testSRParams(), []*srView{v}, nil, 1)
	lfib := res.repaired(&failedPaths{ifs: map[int]bool{1: true}})
	if e := lfib[16002]; len(e.Paths) != 1 || e.Paths[0].NextHop != ip("10.0.0.3") {
		t.Errorf("16002 is not on the repair path: %+v", e)
	}
	if e := lfib[16082]; len(e.Paths) != 1 || !e.equal(res.lfib[16082]) {
		t.Errorf("algorithm 128's label left its paths: %+v", e)
	}
}
