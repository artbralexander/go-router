package main

import (
	"io"
	"log/slog"
	"net/netip"
	"sync"
)

// PIM's hellos and queries do not wait for the kernel (late.go): what the loop asks and orders
// about interfaces, group memberships and the multicast forwarding table goes through here.

// pimIfKey names a configured interface.
type pimIfKey struct{ name, addr string }

// pimSocks is what an interface needs open: PIM's socket, and IGMP's or MLD's.
type pimSocks struct{ pim, igmp pktConn }

func (s pimSocks) Close() error {
	_ = s.pim.Close()
	return s.igmp.Close()
}

func (p *PIM) openSocks() func(*ifaceInfo) (pimSocks, error) {
	openPIM, openIGMP := p.openPIM, p.openIGMP
	return func(info *ifaceInfo) (s pimSocks, err error) {
		if s.pim, err = openPIM(info); err != nil {
			return s, err
		}
		if s.igmp, err = openIGMP(info); err != nil {
			s.pim.Close()
		}
		return s, err
	}
}

func (p *PIM) resolver(name, addr string) func() (*ifaceInfo, error) {
	resolve := p.resolve
	return func() (*ifaceInfo, error) { return resolve(name, addr) }
}

// lateMember is a membership the kernel has not answered for yet.
type lateMember struct {
	mu   sync.Mutex
	c    io.Closer
	err  error
	left bool
}

func (m *lateMember) Close() error {
	m.mu.Lock()
	c := m.c
	m.c, m.left = nil, true
	m.mu.Unlock()
	if c != nil {
		lateClose(c)
	}
	return nil
}

func (m *lateMember) refused() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err != nil
}

// joinLate makes the router a member of a group. An error that comes late is logged.
func (p *PIM) joinLate(ifc *ifaceInfo, g, s netip.Addr) (io.Closer, error) {
	m, join, log := &lateMember{}, p.joinGroup, p.log
	info := *ifc
	done := make(chan struct{})
	waited := false
	go func() {
		c, err := join(&info, g, s)
		m.mu.Lock()
		left, late := m.left, waited
		if err != nil {
			m.err = err
		} else if !left {
			m.c = c
		}
		m.mu.Unlock()
		close(done)
		switch {
		case err != nil && late && !left:
			log.Warn("cannot join group", "if", info.Name, "group", g, "err", err)
		case err == nil && left:
			c.Close()
		}
	}()
	lateWait(done)
	m.mu.Lock()
	defer m.mu.Unlock()
	waited = true
	return m, m.err
}

// lateMroute is the forwarding plane whose orders do not keep the caller waiting. They are
// carried out in the order they were given: an entry names interfaces that must be there.
type lateMroute struct {
	mrouteDP
	w   lateWriter[struct{}]
	log *slog.Logger

	mu   sync.Mutex
	vifs map[int]error   // refused after the caller had gone on
	mfcs map[sgKey]error // likewise
}

func newLateMroute(dp mrouteDP, log *slog.Logger) *lateMroute {
	return &lateMroute{mrouteDP: dp, log: log, vifs: map[int]error{}, mfcs: map[sgKey]error{}}
}

// order runs f in its turn; note is told of an error that came after order returned.
func (m *lateMroute) order(f func() error, note func(error)) error {
	var mu sync.Mutex
	var result error
	returned := false
	_ = m.w.do(struct{}{}, false, func() error {
		err := f()
		mu.Lock()
		defer mu.Unlock()
		if result = err; returned {
			m.mu.Lock()
			note(err)
			m.mu.Unlock()
		}
		return nil
	})
	mu.Lock()
	defer mu.Unlock()
	returned = true
	return result
}

func (m *lateMroute) AddVIF(vif int, ifc *ifaceInfo, register bool) error {
	info := *ifc
	m.mu.Lock()
	delete(m.vifs, vif)
	m.mu.Unlock()
	return m.order(func() error { return m.mrouteDP.AddVIF(vif, &info, register) }, func(err error) {
		if err != nil {
			m.vifs[vif] = err
		}
	})
}

func (m *lateMroute) DelVIF(vif int) error {
	return m.order(func() error { return m.mrouteDP.DelVIF(vif) }, func(error) { delete(m.vifs, vif) })
}

func (m *lateMroute) SetMFC(src, grp netip.Addr, iif int, oifs []int) error {
	return m.order(func() error { return m.mrouteDP.SetMFC(src, grp, iif, oifs) }, func(err error) {
		delete(m.mfcs, sgKey{src, grp})
		if err != nil {
			m.mfcs[sgKey{src, grp}] = err
		}
	})
}

func (m *lateMroute) DelMFC(src, grp netip.Addr) error {
	return m.order(func() error { return m.mrouteDP.DelMFC(src, grp) }, func(error) { delete(m.mfcs, sgKey{src, grp}) })
}

func (m *lateMroute) Close() error {
	m.w.flush()
	return m.mrouteDP.Close()
}

// takeRefused hands out, once, what the kernel refused after the caller had gone on.
func (m *lateMroute) takeRefused() (vifs map[int]error, mfcs map[sgKey]error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.vifs)+len(m.mfcs) == 0 {
		return nil, nil
	}
	vifs, mfcs = m.vifs, m.mfcs
	m.vifs, m.mfcs = map[int]error{}, map[sgKey]error{}
	return vifs, mfcs
}

// lateRefusals takes back what an order that failed late was to do, so that it is tried again.
func (p *PIM) lateRefusals() {
	m, ok := p.mr.(*lateMroute)
	if !ok {
		return
	}
	vifs, mfcs := m.takeRefused()
	for v, err := range vifs {
		if v == p.regVif {
			p.log.Warn("register vif", "err", err)
			p.regVif = -1
			p.recompute()
		} else if i := p.byVif[v]; i != nil && i == p.core {
			p.log.Warn("add vif", "if", i.ifc.Name, "err", err)
			p.dropCore() // the multicast VPN attaches it again
			p.recompute()
		} else if i != nil {
			p.removeIface(i, "add vif: "+err.Error())
		}
	}
	for k, err := range mfcs {
		p.log.Warn("mfc set failed", "src", k.S, "group", k.G, "err", err)
		delete(p.mfc, k)
		p.dirty = true
	}
}
