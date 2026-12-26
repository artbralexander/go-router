package main

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// line builds src LAN - R1 - R2 - R3 - receiver LAN, with the RP on R2.
type pimLine struct {
	l          *pimLab
	r1, r2, r3 *pimLabRouter
	src, rcv   *pimHost
}

func newPIMLine(t *testing.T, rp bool) *pimLine {
	l := newPIMLab(t)
	cfg := PIMConfig{}
	if rp {
		cfg.RPs = []PIMRPConf{{Address: "10.12.0.2"}}
	}
	conn := func(p, nh, ifn string) pimRoute { return pimRoute{netip.MustParsePrefix(p), ip(nh), ifn} }
	x := &pimLine{l: l}
	x.r1 = l.router("R1", "1.1.1.1", cfg, []pimRoute{conn("10.3.0.0/24", "10.12.0.2", "R1-b"), conn("10.23.0.0/24", "10.12.0.2", "R1-b")},
		pimLabIf{seg: "src", addr: "10.1.0.1/24"}, pimLabIf{seg: "l12", addr: "10.12.0.1/24"})
	x.r2 = l.router("R2", "2.2.2.2", cfg, []pimRoute{conn("10.1.0.0/24", "10.12.0.1", "R2-a"), conn("10.3.0.0/24", "10.23.0.3", "R2-b")},
		pimLabIf{seg: "l12", addr: "10.12.0.2/24"}, pimLabIf{seg: "l23", addr: "10.23.0.2/24"})
	x.r3 = l.router("R3", "3.3.3.3", cfg, []pimRoute{conn("10.1.0.0/24", "10.23.0.2", "R3-a"), conn("10.12.0.0/24", "10.23.0.2", "R3-a")},
		pimLabIf{seg: "l23", addr: "10.23.0.3/24"}, pimLabIf{seg: "rcv", addr: "10.3.0.3/24"})
	x.src = l.host("src", "10.1.0.100")
	x.rcv = l.host("rcv", "10.3.0.100")
	return x
}

func (r *pimLabRouter) status() PIMStatus { return r.pim.Status() }

// ifst is the first interface's status (zero before the router has started).
func (r *pimLabRouter) ifst() PIMIfaceStatus {
	if is := r.pim.Status().Interfaces; len(is) > 0 {
		return is[0]
	}
	return PIMIfaceStatus{}
}

func TestPIMNeighborsAndDR(t *testing.T) {
	x := newPIMLine(t, false)
	waitFor(t, 10*time.Second, "r1-r2 and r2-r3 neighbors", func() bool {
		return len(x.r1.status().Neighbors) == 1 && len(x.r2.status().Neighbors) == 2 && len(x.r3.status().Neighbors) == 1
	})
	st := x.r1.status()
	if st.Neighbors[0].Address != "10.12.0.2" || st.Neighbors[0].Interface != "R1-b" {
		t.Errorf("r1 neighbor %+v", st.Neighbors[0])
	}
	// R2 has the higher address on l12, so it is the DR there
	for _, i := range st.Interfaces {
		if i.Name == "R1-b" && i.DR != "10.12.0.2" {
			t.Errorf("DR on l12 = %s, want 10.12.0.2", i.DR)
		}
		if i.Name == "R1-a" && i.DR != "10.1.0.1" {
			t.Errorf("DR on the source LAN = %s", i.DR)
		}
	}
}

func TestPIMDRPriority(t *testing.T) {
	t.Parallel()
	l := newPIMLab(t)
	hi, lo := 100, 1
	a := l.router("A", "1.1.1.1", PIMConfig{}, nil, pimLabIf{seg: "lan", addr: "10.9.0.1/24", prio: &hi})
	b := l.router("B", "2.2.2.2", PIMConfig{}, nil, pimLabIf{seg: "lan", addr: "10.9.0.2/24", prio: &lo})
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(a.status().Neighbors) == 1 && len(b.status().Neighbors) == 1 })
	waitFor(t, 5*time.Second, "A elected", func() bool {
		return a.ifst().DR == "10.9.0.1" && b.ifst().DR == "10.9.0.1"
	})
	// removing the priority advantage hands the DR role to the higher address
	hi2 := 1
	a.pim.mu.Lock()
	a.pim.ifaces[0].drPrio = uint32(hi2)
	a.pim.mu.Unlock()
	// the new priority is advertised in the next hello
	waitFor(t, 10*time.Second, "B elected", func() bool {
		return b.ifst().DR == "10.9.0.2" && a.ifst().DR == "10.9.0.2"
	})
}

func TestPIMSSMTree(t *testing.T) {
	t.Parallel()
	x := newPIMLine(t, false)
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(x.r2.status().Neighbors) == 2 })
	x.rcv.join("232.1.1.1", true, "10.1.0.100")
	x.l.stream("src", "10.1.0.100", "232.1.1.1")
	waitFor(t, 15*time.Second, "data at the receiver", func() bool { return x.rcv.got("10.1.0.100", "232.1.1.1") > 3 })
	// every router holds (S,G) state with no shared tree
	for _, r := range []*pimLabRouter{x.r1, x.r2, x.r3} {
		r.pim.mu.Lock()
		_, star := r.pim.stars[ip("232.1.1.1")]
		sg := r.pim.sgs[sgKey{ip("10.1.0.100"), ip("232.1.1.1")}]
		r.pim.mu.Unlock()
		if star || sg == nil {
			t.Errorf("%s: star=%v sg=%v", r.name, star, sg != nil)
		}
	}
	e, ok := x.r1.mr.entry("10.1.0.100", "232.1.1.1")
	if !ok || e.iif != 0 || len(e.oifs) != 1 || e.oifs[0] != 1 {
		t.Errorf("r1 mfc %+v %v", e, ok)
	}
	// a source nobody asked for is not forwarded
	x.l.stream("src", "10.1.0.100", "232.9.9.9")
	time.Sleep(600 * time.Millisecond)
	if e, ok := x.r1.mr.entry("10.1.0.100", "232.9.9.9"); ok && len(e.oifs) != 0 {
		t.Errorf("unwanted group forwarded: %+v", e)
	}
	if x.rcv.got("10.1.0.100", "232.9.9.9") != 0 {
		t.Error("receiver got a group it never joined")
	}
}

func TestPIMASMRegisterAndSPT(t *testing.T) {
	t.Parallel()
	x := newPIMLine(t, true)
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(x.r2.status().Neighbors) == 2 })
	x.rcv.join("239.1.1.1", false)
	// the shared tree reaches the RP
	waitFor(t, 15*time.Second, "(*,G) at the RP", func() bool {
		x.r2.pim.mu.Lock()
		defer x.r2.pim.mu.Unlock()
		s := x.r2.pim.stars[ip("239.1.1.1")]
		return s != nil && len(s.down) == 1
	})
	x.l.stream("src", "10.1.0.100", "239.1.1.1")
	waitFor(t, 20*time.Second, "data at the receiver", func() bool { return x.rcv.got("10.1.0.100", "239.1.1.1") > 3 })
	// the first-hop router registered, then the RP told it to stop once native traffic arrived
	waitFor(t, 20*time.Second, "register-stop at the first-hop router", func() bool {
		x.r1.pim.mu.Lock()
		defer x.r1.pim.mu.Unlock()
		sg := x.r1.pim.sgs[sgKey{ip("10.1.0.100"), ip("239.1.1.1")}]
		return sg != nil && sg.fhr && !sg.regStop.IsZero()
	})
	// R1 forwards natively toward the RP and no longer through the register VIF
	waitFor(t, 10*time.Second, "native forwarding", func() bool {
		e, ok := x.r1.mr.entry("10.1.0.100", "239.1.1.1")
		if !ok {
			return false
		}
		for _, o := range e.oifs {
			if o == maxVIFs-1 { // register vif
				return false
			}
		}
		return len(e.oifs) == 1 && e.oifs[0] == 1
	})
	// the RP now expects the source on its interface toward R1
	waitFor(t, 10*time.Second, "rp on the shortest-path tree", func() bool {
		e, ok := x.r2.mr.entry("10.1.0.100", "239.1.1.1")
		return ok && e.iif == 0
	})
	// delivery continues after the register stops
	before := x.rcv.got("10.1.0.100", "239.1.1.1")
	time.Sleep(time.Second)
	if x.rcv.got("10.1.0.100", "239.1.1.1") <= before {
		t.Error("delivery stopped after the register-stop")
	}
}

func TestPIMASMNoReceiversStopsRegister(t *testing.T) {
	x := newPIMLine(t, true)
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(x.r2.status().Neighbors) == 2 })
	x.l.stream("src", "10.1.0.100", "239.2.2.2")
	waitFor(t, 15*time.Second, "register-stop with no receivers", func() bool {
		x.r1.pim.mu.Lock()
		defer x.r1.pim.mu.Unlock()
		sg := x.r1.pim.sgs[sgKey{ip("10.1.0.100"), ip("239.2.2.2")}]
		return sg != nil && !sg.regStop.IsZero()
	})
	if x.rcv.got("10.1.0.100", "239.2.2.2") != 0 {
		t.Error("data delivered with no receivers")
	}
}

func TestPIMLeaveRemovesState(t *testing.T) {
	t.Parallel()
	x := newPIMLine(t, true)
	waitFor(t, 10*time.Second, "neighbors", func() bool { return len(x.r2.status().Neighbors) == 2 })
	x.rcv.join("239.3.3.3", false)
	waitFor(t, 15*time.Second, "(*,G) at the RP", func() bool {
		x.r2.pim.mu.Lock()
		defer x.r2.pim.mu.Unlock()
		return x.r2.pim.stars[ip("239.3.3.3")] != nil
	})
	x.rcv.leave("239.3.3.3")
	waitFor(t, 20*time.Second, "state removed everywhere", func() bool {
		for _, r := range []*pimLabRouter{x.r2, x.r3} {
			r.pim.mu.Lock()
			s := r.pim.stars[ip("239.3.3.3")]
			r.pim.mu.Unlock()
			if s != nil {
				return false
			}
		}
		return true
	})
}

func TestPIMIGMPQuerierElection(t *testing.T) {
	l := newPIMLab(t)
	a := l.router("A", "1.1.1.1", PIMConfig{}, nil, pimLabIf{seg: "lan", addr: "10.9.0.1/24"})
	b := l.router("B", "2.2.2.2", PIMConfig{}, nil, pimLabIf{seg: "lan", addr: "10.9.0.2/24"})
	waitFor(t, 10*time.Second, "lowest address queries", func() bool {
		return a.ifst().Querier == "10.9.0.1" && b.ifst().Querier == "10.9.0.1"
	})
}

func TestPIMConfigValidation(t *testing.T) {
	for name, c := range map[string]PIMConfig{
		"bad rp":        {RPs: []PIMRPConf{{Address: "nope"}}},
		"ipv6 rp":       {RPs: []PIMRPConf{{Address: "2001:db8::1"}}},
		"unicast range": {RPs: []PIMRPConf{{Address: "10.0.0.1", PIMGroups: PIMGroups{Group: "10.0.0.0/8"}}}},
		"bad igmp":      {Interfaces: []PIMIfaceConf{{Name: "eth0", IGMPVersion: 1}}},
		"duplicate":     {Interfaces: []PIMIfaceConf{{Name: "eth0"}, {Name: "eth0"}}},
		"no name":       {Interfaces: []PIMIfaceConf{{}}},
		"bad ssm":       {SSMRange: "10.0.0.0/8"},
	} {
		if err := c.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := PIMConfig{Interfaces: []PIMIfaceConf{{Name: "eth0", IGMPVersion: 2}}, RPs: []PIMRPConf{{Address: "10.0.0.1", PIMGroups: PIMGroups{Group: "239.0.0.0/8"}}}, SSMRange: "232.0.0.0/8"}
	if err := ok.validate(); err != nil {
		t.Error(err)
	}
}

// PIM: a second interface comes while the kernel is stuck, and entries cannot be written.
func TestPIMNeighborOutlivesStuckKernel(t *testing.T) {
	t.Parallel()
	steady(t, 3500*time.Millisecond, time.Second, func() error {
		k := newStall(t)
		defer k.release() // the routers of a failed attempt stop, too
		l := newPIMLab(t)
		conn := func(p, nh, ifn string) pimRoute { return pimRoute{netip.MustParsePrefix(p), ip(nh), ifn} }
		var mu sync.Mutex
		noCarrier := true
		l.prep = func(p *PIM) {
			resolve, openPIM, own := p.resolve, p.openPIM, p.localAddrs
			p.resolve = func(n, a string) (*ifaceInfo, error) {
				k.wait()
				mu.Lock()
				defer mu.Unlock()
				if n == "R1-c" && noCarrier {
					return nil, errors.New("down")
				}
				return resolve(n, a)
			}
			p.openPIM = func(i *ifaceInfo) (pktConn, error) { k.wait(); return openPIM(i) }
			p.localAddrs = func() map[netip.Addr]bool { k.wait(); return own() }
		}
		r1 := l.router("R1", "1.1.1.1", PIMConfig{}, []pimRoute{conn("10.3.0.0/24", "10.12.0.2", "R1-b")},
			pimLabIf{seg: "src", addr: "10.1.0.1/24"}, pimLabIf{seg: "l12", addr: "10.12.0.1/24"}, pimLabIf{seg: "late", addr: "10.9.0.1/24"})
		l.prep = nil
		r2 := l.router("R2", "2.2.2.2", PIMConfig{}, []pimRoute{conn("10.1.0.0/24", "10.12.0.1", "R2-a")},
			pimLabIf{seg: "l12", addr: "10.12.0.2/24"}, pimLabIf{seg: "rcv", addr: "10.3.0.3/24"})
		l.host("src", "10.1.0.100")
		rcv := l.host("rcv", "10.3.0.100")
		nbr := func() *pimNbr {
			r2.pim.mu.Lock()
			defer r2.pim.mu.Unlock()
			for _, i := range r2.pim.ifaces {
				for _, n := range i.nbrs {
					return n
				}
			}
			return nil
		}
		waitFor(t, 10*time.Second, "neighbors", func() bool { return nbr() != nil && len(r1.status().Neighbors) == 1 })
		before := nbr()
		k.stick()
		r1.mr.kernel.stick()
		defer r1.mr.kernel.release()
		mu.Lock()
		noCarrier = false
		mu.Unlock()
		rcv.join("232.1.1.1", true, "10.1.0.100")
		l.stream("src", "10.1.0.100", "232.1.1.1")
		time.Sleep(lateHold)
		if k.asked.Load() == 0 || r1.mr.kernel.asked.Load() == 0 {
			return errors.New("nobody asked the stuck kernel")
		}
		if nbr() != before {
			return errors.New("R2 lost its neighbor")
		}
		k.release()
		r1.mr.kernel.release()
		if err := within(10*time.Second, "data at the receiver", func() bool { return rcv.got("10.1.0.100", "232.1.1.1") > 3 }); err != nil {
			return err
		}
		waitFor(t, 10*time.Second, "the new interface", func() bool { return len(r1.status().Interfaces) == 3 })
		if nbr() != before {
			return errors.New("R2 lost its neighbor afterwards")
		}
		return nil
	})
}

// refusingMR refuses an order after its caller has gone on.
type refusingMR struct {
	*fakeMR
	mu  sync.Mutex
	err error
}

func (m *refusingMR) SetMFC(s, g netip.Addr, iif int, oifs []int) error {
	m.kernel.wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

func TestPIMLateRefusal(t *testing.T) {
	t.Parallel()
	dp := &refusingMR{fakeMR: &fakeMR{}, err: errors.New("no room")}
	m := newLateMroute(dp, discardLogger())
	k := sgKey{ip("10.1.0.1"), ip("239.1.1.1")}
	if err := m.SetMFC(k.S, k.G, 0, nil); err == nil {
		t.Error("a quick refusal was not reported")
	}
	dp.kernel.stick()
	if err := m.SetMFC(k.S, k.G, 0, nil); err != nil {
		t.Error(err)
	}
	p := &PIM{mr: m, mfc: map[sgKey]mfcEntry{k: {}}, regVif: -1, log: discardLogger()}
	p.lateRefusals()
	if len(p.mfc) != 1 {
		t.Error("taken back too early")
	}
	dp.kernel.release()
	m.w.flush()
	p.lateRefusals()
	if len(p.mfc) != 0 || !p.dirty {
		t.Error("the entry is not written again")
	}
}
