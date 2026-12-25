package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Adjacencies outlive a kernel that does not answer (late.go). In each test r1 has the stuck
// kernel, and r2, which has the other end of the adjacency, tells whether r1's hellos came.

// lateHold is longer than the hold and dead times of the labs (4 or 5 seconds).
const lateHold = 7 * time.Second

func TestOSPFAdjacencyOutlivesStuckKernel(t *testing.T) {
	t.Parallel()
	steady(t, 4*time.Second, time.Second, func() error {
		k := newStall(t)
		defer k.release() // the routers of a failed attempt stop, too
		l := newOSPFLab(t)
		l.setDown("r1-c", true)
		l.prep = func(o *OSPF) {
			resolve, open := o.resolve, o.openSock
			o.resolve = func(n, a string) (*ifaceInfo, error) { k.wait(); return resolve(n, a) }
			o.openSock = func(i *ifaceInfo) (pktConn, error) { k.wait(); return open(i) }
		}
		// broadcast: r1 becomes the DR of the second link while the kernel is stuck
		r1 := l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.1/24", cost: 10},
			labIf{addr: "10.1.1.1/32", loop: true}, labIf{seg: "late", addr: "10.0.99.1/24", cost: 7, bcast: true})
		l.prep = nil
		r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10})
		ospfWantRoute(t, r2, "10.1.1.1/32", 10)
		nbr := func() (n *ospfNbr, state int) {
			r2.mu.Lock()
			defer r2.mu.Unlock()
			for _, n = range r2.ifaces[0].nbrs {
				return n, n.state
			}
			return nil, 0
		}
		before, _ := nbr()
		k.stick()
		l.setDown("r1-c", false) // it is there now, but nobody can tell r1
		time.Sleep(lateHold)
		if k.asked.Load() == 0 {
			return errors.New("nobody asked the stuck kernel")
		}
		if n, state := nbr(); n != before || state != nbrFull {
			return fmt.Errorf("r2 lost the adjacency: state %d", state)
		}
		k.release()
		ospfWantRoute(t, r2, "10.0.99.0/24", 17)
		if n, _ := nbr(); n != before {
			return errors.New("r2 lost the adjacency afterwards")
		}
		_ = r1
		return nil
	})
}

func TestOSPF6AdjacencyOutlivesStuckKernel(t *testing.T) {
	t.Parallel()
	steady(t, 4*time.Second, time.Second, func() error {
		k := newStall(t)
		defer k.release() // the routers of a failed attempt stop, too
		l := newOSPF6Lab(t)
		l.setDown("r1-b", true)
		l.prep = func(o *OSPF6) {
			resolve, open := o.resolve, o.openSock
			o.resolve = func(n string) (*ifaceInfo, error) { k.wait(); return resolve(n) }
			o.openSock = func(i *ifaceInfo) (pktConn, error) { k.wait(); return open(i) }
		}
		l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::1/64", ll: "fe80::1", cost: 10},
			labIf6{seg: "late", addr: "2001:db8:99::1/64", ll: "fe80::11", cost: 7, bcast: true})
		l.prep = nil
		r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s", addr: "2001:db8:12::2/64", ll: "fe80::2", cost: 10})
		eventually(t, 30*time.Second, "full", func() bool { return ospf6Full(r2) == 1 })
		nbr := func() *ospf6Nbr {
			r2.mu.Lock()
			defer r2.mu.Unlock()
			return r2.ifaces[0].nbrs[0x01010101]
		}
		before := nbr()
		k.stick()
		l.setDown("r1-b", false)
		time.Sleep(lateHold)
		if k.asked.Load() == 0 {
			return errors.New("nobody asked the stuck kernel")
		}
		if nbr() != before || ospf6Full(r2) != 1 {
			return errors.New("r2 lost the adjacency")
		}
		k.release()
		ospf6WantRoute(t, r2, "2001:db8:99::/64", 17)
		if nbr() != before {
			return errors.New("r2 lost the adjacency afterwards")
		}
		return nil
	})
}

func TestISISAdjacencyOutlivesStuckKernel(t *testing.T) {
	t.Parallel()
	steady(t, 5*time.Second, time.Second, func() error {
		k := newStall(t)
		defer k.release() // the routers of a failed attempt stop, too
		n := newISISNet(t)
		r1 := n.router(isisCfg("r1", "0000.0000.0001", "", fastIf("eth0"), fastIf("eth1")),
			isisIf{"eth0", "l12", "10.0.12.1/24"}, isisIf{"eth1", "l9", "10.0.99.1/24"})
		r2 := n.router(isisCfg("r2", "0000.0000.0002", "", fastIf("eth0")), isisIf{"eth0", "l12", "10.0.12.2/24"})
		resolve, open := r1.s.resolve, r1.s.openSock
		first := newStall(t) // eth1 is what the kernel does not tell about, from the start
		first.stick()
		defer first.release()
		r1.s.resolve = func(name, addr string) (*ifaceInfo, error) {
			if name == "eth1" {
				first.wait()
			}
			k.wait()
			return resolve(name, addr)
		}
		r1.s.openSock = func(i *ifaceInfo) (frameConn, error) { k.wait(); return open(i) }
		n.start()
		adj := func() *isisAdj {
			r2.s.mu.Lock()
			defer r2.s.mu.Unlock()
			for _, c := range r2.s.circuits {
				for _, a := range c.adjs {
					if a.state == adjUp {
						return a
					}
				}
			}
			return nil
		}
		eventually(t, 20*time.Second, "the adjacency", func() bool { return adj() != nil })
		before := adj()
		k.stick()
		time.Sleep(lateHold)
		if k.asked.Load() == 0 {
			return errors.New("nobody asked the stuck kernel")
		}
		if adj() != before {
			return errors.New("r2 lost the adjacency")
		}
		k.release()
		first.release()
		wantRoute(t, r2, "10.0.99.0/24", "10.0.12.1")
		if adj() != before {
			return errors.New("r2 lost the adjacency afterwards")
		}
		return nil
	})
}

// stuckLFIB is a label table whose writes wait.
type stuckLFIB struct {
	*fakeLFIB
	k *stall
}

func (f stuckLFIB) Replace(label uint32, p []lfibPath) error {
	f.k.wait()
	return f.fakeLFIB.Replace(label, p)
}
func (f stuckLFIB) Delete(label uint32) error { f.k.wait(); return f.fakeLFIB.Delete(label) }

func TestLDPSessionOutlivesStuckKernel(t *testing.T) {
	if ln, err := net.Listen("tcp4", "127.0.9.1:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	t.Parallel()
	steady(t, 4*time.Second, time.Second, func() error {
		bus := newLDPBus()
		cfg := MPLSConfig{HelloHoldtime: 4, Holdtime: 6}
		a := newLDPTestRouter(t, bus, cfg, "127.0.9.1", map[string]string{"ab": "10.0.1.1/24"})
		b := newLDPTestRouter(t, bus, cfg, "127.0.9.2", map[string]string{"ab": "10.0.1.2/24"})
		k := &a.net.kernel
		defer func() { // another attempt needs the addresses
			k.release()
			a.stop()
			b.stop()
		}()
		a.l.mu.Lock()
		a.l.dp = stuckLFIB{a.lfib, k}
		a.l.mu.Unlock()
		a.ospf("127.0.9.2/32", "10.0.1.2")
		b.ospf("127.0.9.1/32", "10.0.1.1")
		sess := func() *ldpSession {
			b.l.mu.Lock()
			defer b.l.mu.Unlock()
			for _, s := range b.l.sessions {
				if s.state == "operational" {
					return s
				}
			}
			return nil
		}
		ldpWait(t, "the session", func() bool { return sess() != nil })
		before := sess()
		k.stick()
		for i := 0; i < 20; i++ { // each needs an entry in the label table
			a.ospf(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 77, byte(i), 0}), 24).String(), "10.0.1.2")
			time.Sleep(lateHold / 20)
		}
		if k.asked.Load() == 0 {
			return errors.New("nobody asked the stuck kernel")
		}
		if sess() != before {
			return errors.New("b lost the session")
		}
		n := a.lfib.size()
		k.release()
		ldpWait(t, "the labels in the kernel", func() bool { return a.lfib.size() >= n+20 })
		if sess() != before {
			return errors.New("b lost the session afterwards")
		}
		return nil
	})
}
