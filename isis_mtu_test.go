package main

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// mtuConn is a port with an MTU: longer frames are neither sent nor received.
type mtuConn struct {
	frameConn
	mtu *atomic.Int32
}

func (c mtuConn) Send(to net.HardwareAddr, pdu []byte) error {
	if len(pdu)+3 > int(c.mtu.Load()) {
		return syscall.EMSGSIZE
	}
	return c.frameConn.Send(to, pdu)
}

func (c mtuConn) Recv(buf []byte) ([]byte, net.HardwareAddr, error) {
	for {
		b, src, err := c.frameConn.Recv(buf)
		if err != nil || len(b)+3 <= int(c.mtu.Load()) {
			return b, src, err
		}
	}
}

func (r *isisRouter) withMTU(mtu *atomic.Int32) {
	resolve, open := r.s.resolve, r.s.openSock
	r.s.resolve = func(name, addr string) (*ifaceInfo, error) {
		i, err := resolve(name, addr)
		if err != nil {
			return nil, err
		}
		x := *i
		x.MTU = int(mtu.Load())
		return &x, nil
	}
	r.s.openSock = func(i *ifaceInfo) (frameConn, error) {
		c, err := open(i)
		return mtuConn{c, mtu}, err
	}
}

// Two routers whose link gets another MTU, one after the other, keep their adjacency when
// that takes less than the hold time, and have it back at once when it takes longer.
func TestISISMTUChange(t *testing.T) {
	for _, network := range []string{"", "broadcast"} {
		t.Run(orStr(network, "p2p"), func(t *testing.T) {
			t.Parallel()
			steady(t, 5*time.Second, time.Second, func() error { return isisMTUChange(t, network) })
		})
	}
}

func isisMTUChange(t *testing.T, network string) error {
	n := newISISNet(t)
	var mtu [2]atomic.Int32
	var rs [2]*isisRouter
	for i := range rs {
		mtu[i].Store(1500)
		f := fastIf("eth0")
		if f.Network = network; network != "" {
			f.HelloMultiplier = 15 // the designated router's hold time is a third of it
		}
		rs[i] = n.router(isisCfg(fmt.Sprintf("r%d", i+1), fmt.Sprintf("0000.0000.000%d", i+1), "", f), isisIf{"eth0", "l12", fmt.Sprintf("10.0.12.%d/24", i+1)})
		rs[i].withMTU(&mtu[i])
	}
	n.start()
	up := func() bool {
		return !slices.ContainsFunc(rs[:], func(r *isisRouter) bool {
			a := r.s.Status().Adjacency
			return len(a) != 1 || a[0].State != "Up"
		})
	}
	if err := within(20*time.Second, "the adjacency", up); err != nil {
		return err
	}
	for _, to := range []int32{1400, 1500} {
		mtu[0].Store(to)
		time.Sleep(500 * time.Millisecond)
		mtu[1].Store(to)
		for end := time.Now().Add(7 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if !up() {
				return fmt.Errorf("MTU %d: the adjacency was lost", to)
			}
		}
	}
	// the second router follows long after the first has given up
	mtu[0].Store(1200)
	if err := within(30*time.Second, "the adjacency to end", func() bool { return !up() }); err != nil {
		return err
	}
	mtu[1].Store(1200)
	return within(5*time.Second, "the adjacency after the second router's change", up)
}

// Before a restart this router had LSPs with higher sequence numbers. Every neighbor sends
// its copy: the first makes the router raise its own number, and none may make it purge an
// LSP that it has.
func TestISISOwnLSPFromTwoNeighbors(t *testing.T) {
	n := newISISNet(t)
	r := n.router(isisCfg("r1", "0000.0000.0001", "level-2-only", fastIf("eth0"), fastIf("eth1")),
		isisIf{"eth0", "a", "10.0.12.1/24"}, isisIf{"eth1", "b", "10.0.13.1/24"})
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, ic := range s.cfg.Interfaces {
		if _, err := s.openCircuit(n.ctx, ic, byte(i+1)); err != nil && !errors.Is(err, errNotYet) {
			t.Fatal(err)
		}
	}
	waitForLocked(s, func() bool { s.lastWatch = time.Time{}; s.watchIfaces(); return len(s.circuits) == 2 })
	if len(s.circuits) != 2 {
		t.Fatal("no circuits")
	}
	lv := s.lv[2]
	old := func(id lspID, seq uint32) *isisLSP { return s.makeLSP(lv, id, seq, 1000, 3, []byte{1, 2, 1, 49}) }
	copyFrom := func(c int, l *isisLSP) {
		s.recvOwnLSP(lv, s.circuits[c], s.circuits[c].ls[2], l, lv.lsdb[l.id])
	}
	var first, fifth lspID
	copy(first[:], s.sys[:])
	fifth = first
	fifth[7] = 5
	want := func(when string, id lspID, seq uint32, life bool) {
		t.Helper()
		if l := lv.lsdb[id]; l == nil || l.seq != seq || (l.remaining() > 0) != life {
			t.Fatalf("%s: %+v, want number %d, valid %v", when, l, seq, life)
		}
	}
	// before the first origination
	copyFrom(0, old(first, 40))
	if l := lv.lsdb[first]; l != nil || !lv.dirty {
		t.Fatalf("an LSP that is about to be made: %+v, dirty %v", l, lv.dirty)
	}
	s.originate(lv)
	want("own LSP", first, 41, true)
	content := slices.Clone(lv.lsdb[first].content)
	copyFrom(0, old(first, 50))
	want("first neighbor's copy", first, 51, true)
	copyFrom(1, old(first, 50))
	want("second neighbor's copy", first, 51, true)
	if _, ok := s.circuits[1].ls[2].srm[first]; !ok {
		t.Error("the second neighbor, which has an old one, is not sent the new LSP")
	}
	now := *lv.lsdb[first]
	copyFrom(1, &now)
	if _, ok := s.circuits[1].ls[2].srm[first]; ok {
		t.Error("a neighbor that has the LSP is sent it again")
	}
	copyFrom(1, s.makeLSP(lv, first, 60, 0, 0, nil))
	want("a purge by somebody else", first, 61, true)
	if !slices.Equal(lv.lsdb[first].content, content) || !slices.Equal(lv.lsdb[first].raw[27:], content[1:]) {
		t.Errorf("its content changed")
	}
	// one that this router does not make any more still goes
	copyFrom(0, old(fifth, 7))
	want("an old fragment", fifth, 8, false)
}

func waitForLocked(s *ISIS, f func() bool) {
	for range 100 {
		if f() {
			return
		}
		s.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		s.mu.Lock()
	}
}
