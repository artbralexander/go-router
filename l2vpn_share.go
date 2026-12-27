package main

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// The pseudowires and EVPN over MPLS use one dataplane: an interface of the core can have
// only one decapsulation program. l2Share opens it for the first user and closes it after
// the last; each user has a view that knows what it made, so that one can stop without
// the other noticing.

type l2Share struct {
	mu     sync.Mutex
	open1  func() (l2Dataplane, error) // newL2Dataplane; replaced in tests
	dp     l2Dataplane
	users  []*l2User
	bridge map[int]*l2User // who a bridge domain belongs to now
	// xdpMode is "l2vpn xdp-mode" (l2vpn_xdp.go)
	xdpMode string
}

// l2User is one user's view of the dataplane.
type l2User struct {
	l2Dataplane
	s    *l2Share
	core []string
	pws  map[string]bool
	xcs  map[string]bool
}

func (s *l2Share) open() (*l2User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dp == nil {
		open := s.open1
		if open == nil {
			open = newL2Dataplane
		}
		dp, err := open()
		if err != nil {
			return nil, err
		}
		s.dp, s.bridge = dp, map[int]*l2User{}
		if x, ok := dp.(l2XDP); ok {
			_ = x.SetXDPMode(s.xdpMode)
		}
	}
	u := &l2User{l2Dataplane: s.dp, s: s, pws: map[string]bool{}, xcs: map[string]bool{}}
	s.users = append(s.users, u)
	return u, nil
}

// SetCore attaches the decapsulation where any user wants it.
func (u *l2User) SetCore(ifaces []string) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	u.core = slices.Clone(ifaces)
	return u.s.setCore()
}

func (s *l2Share) setCore() error {
	all := []string{}
	for _, u := range s.users {
		for _, n := range u.core {
			all = appendUnique(all, n)
		}
	}
	return s.dp.SetCore(all)
}

func (u *l2User) SetPW(p l2PWPlan) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	u.pws[p.Name] = true
	return u.l2Dataplane.SetPW(p)
}

func (u *l2User) DelPW(name string) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	delete(u.pws, name)
	return u.l2Dataplane.DelPW(name)
}

// SetBridge also takes a bridge domain over that moved here from the other user.
func (u *l2User) SetBridge(b l2BridgePlan) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	u.s.bridge[b.ID] = u
	return u.l2Dataplane.SetBridge(b)
}

func (u *l2User) DelBridge(id int) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	return u.delBridge(id)
}

func (u *l2User) delBridge(id int) error {
	if u.s.bridge[id] != u {
		return nil
	}
	delete(u.s.bridge, id)
	return u.l2Dataplane.DelBridge(id)
}

func (u *l2User) SetXconnect(ac, pw string) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	u.xcs[ac] = true
	return u.l2Dataplane.SetXconnect(ac, pw)
}

func (u *l2User) DelXconnect(ac string) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	delete(u.xcs, ac)
	return u.l2Dataplane.DelXconnect(ac)
}

// Close removes what this user made, and the dataplane after the last one.
func (u *l2User) Close() {
	s := u.s
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.Index(s.users, u)
	if i < 0 {
		return
	}
	s.users = slices.Delete(s.users, i, i+1)
	if len(s.users) == 0 {
		s.dp.Close()
		s.dp, s.bridge = nil, nil
		return
	}
	for ac := range u.xcs {
		_ = u.l2Dataplane.DelXconnect(ac)
	}
	for n := range u.pws {
		_ = u.l2Dataplane.DelPW(n)
	}
	for id := range s.bridge {
		_ = u.delBridge(id)
	}
	_ = s.setCore()
}

// evOps is what the dataplane of pseudowires has for EVPN besides.
type evOps interface {
	SetNexthop(id uint32, v *pwTxValue) error
	NexthopCounters(id uint32) l2PWCounters
	SetNHGroup(id uint32, members []uint32) error
	SetMAC(evi uint32, mac []byte, id uint32) error
	DelMAC(evi uint32, mac []byte) error
	SetSegments(ports []evESPort) error
	SplitDrops(port string) uint64
	SetLease(until time.Time) error // evpn_lease.go
	KeepNeighbors(l []evNear)
	// SetGateway keeps the anycast gateway of an instance to this PE; no address: undo.
	SetGateway(evi uint32, mac net.HardwareAddr, addrs []netip.Addr) error
}

// evL2 is a view for EVPN.
type evL2 struct {
	*l2User
	evOps
}

func (s *l2Share) openEVPN() (*evL2, error) {
	u, err := s.open()
	if err != nil {
		return nil, err
	}
	x, ok := u.l2Dataplane.(evOps)
	if !ok {
		u.Close()
		return nil, fmt.Errorf("this dataplane cannot run EVPN over MPLS")
	}
	return &evL2{u, x}, nil
}
