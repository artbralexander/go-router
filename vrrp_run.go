package main

// The VRRP runtime: one goroutine per group (serve, vrrp_linux.go), a manager
// that the reconciler unit configures, sync groups, and the status the API shows.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// VRRPStatus is one group as "show vrrp" and /api/vrrp report it.
type VRRPStatus struct {
	Interface         string            `json:"interface"`
	ID                int               `json:"id"`
	Family            string            `json:"family"`
	VRF               string            `json:"vrf"`
	State             string            `json:"state"` // Init, Backup, Master, Fault, Shutdown
	Reason            string            `json:"reason,omitempty"`
	Addresses         []string          `json:"addresses"`
	Description       string            `json:"description,omitempty"`
	Priority          int               `json:"priority"`           // configured
	EffectivePriority int               `json:"effective_priority"` // after track decrements and the sync group
	Preempt           bool              `json:"preempt"`
	PreemptDelay      int               `json:"preempt_delay,omitempty"`
	AdvertiseMS       int               `json:"advertise_ms"`
	MasterAddr        string            `json:"master_address,omitempty"`
	MasterAdvertMS    int               `json:"master_advertise_ms,omitempty"`
	Local             string            `json:"local_address,omitempty"`
	VirtualMAC        bool              `json:"virtual_mac"`
	MAC               string            `json:"mac,omitempty"` // the MAC the addresses answer with
	SyncGroup         string            `json:"sync_group,omitempty"`
	Tracks            []VRRPTrackStatus `json:"tracks,omitempty"`
	LastChange        time.Time         `json:"last_change"`
	Transitions       int               `json:"master_transitions"`
	AdvertsSent       uint64            `json:"adverts_sent"`
	AdvertsReceived   uint64            `json:"adverts_received"`
	// SplitBrain: while master, another master keeps advertising (vrrp_ha.go);
	// SplitBrains counts the episodes. SyncSplitBrain: the conntrack sync peer
	// says it is master too (ctsync.go).
	SplitBrain     bool `json:"split_brain,omitempty"`
	SplitBrains    int  `json:"split_brains,omitempty"`
	SyncSplitBrain bool `json:"sync_split_brain,omitempty"`
}

type VRRPTrackStatus struct {
	Track     int  `json:"track"`
	Decrement int  `json:"decrement"`
	Up        bool `json:"up"`
}

// vrrpRun is one running group.
type vrrpRun struct {
	m          *vrrpManager
	cfg        atomic.Pointer[VRRPGroup] // replaced in place for settings that need no restart
	vrf        string
	mainLocal6 bool // an IPv6 address of the global table that a VRF's prefix overlaps
	cancel     context.CancelFunc
	done       chan struct{}
	master     atomic.Bool // holds the addresses (set before the transition hook runs)
	faulted    atomic.Bool // the last serve failed: "vrrp delay minimum" applies

	mu sync.Mutex
	st VRRPStatus
}

// vrrpManager runs the groups of a configuration.
type vrrpManager struct {
	ctx     context.Context
	trackUp func(id int) bool
	serve   func(ctx context.Context, g *vrrpRun) error // vrrp_linux.go; replaced in tests
	retry   time.Duration

	mu     sync.Mutex
	groups map[string]*vrrpRun
	sysctl *vrrpSysctls

	ha vrrpHA // delays, transition hook, history (vrrp_ha.go)
}

func newVRRPManager(ctx context.Context, trackUp func(int) bool) *vrrpManager {
	return &vrrpManager{ctx: ctx, trackUp: trackUp, serve: vrrpServe, retry: time.Second,
		groups: map[string]*vrrpRun{}, sysctl: newVRRPSysctls()}
}

// vrrpHard tells whether two versions of a group differ in what needs the group
// restarted (its addresses, MAC mode, interface or VRF).
func vrrpHard(a, b *VRRPGroup) bool {
	return !slices.Equal(a.Addresses, b.Addresses) || a.VirtualMAC != b.VirtualMAC || a.Shutdown != b.Shutdown
}

// configure starts, updates and stops groups to match c.
func (m *vrrpManager) configure(c *Config) {
	want := map[string]*VRRPGroup{}
	for i := range c.VRRP {
		g := c.VRRP[i]
		g.Addresses = slices.Clone(g.Addresses)
		g.Tracks = slices.Clone(g.Tracks)
		want[g.key()] = &g
	}
	m.ha.configure(c)
	m.mu.Lock()
	var stop []*vrrpRun
	for k, r := range m.groups {
		g := want[k]
		if g == nil || vrrpHard(r.cfg.Load(), g) || r.vrf != c.interfaceVRF(g.Interface) || r.mainLocal6 != vrrpOverlaps6(c, g) {
			stop = append(stop, r)
			delete(m.groups, k)
		}
	}
	m.mu.Unlock()
	for _, r := range stop {
		r.cancel()
		<-r.done
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, g := range want {
		if r := m.groups[k]; r != nil {
			if old := r.cfg.Load(); !sameVRRP(old, g) {
				r.cfg.Store(g)
				slog.Info("VRRP group updated", "interface", g.Interface, "group", g.ID, "family", g.Family)
			}
			continue
		}
		r := &vrrpRun{m: m, vrf: c.interfaceVRF(g.Interface), mainLocal6: vrrpOverlaps6(c, g), done: make(chan struct{})}
		r.cfg.Store(g)
		var ctx context.Context
		ctx, r.cancel = context.WithCancel(m.ctx)
		m.groups[k] = r
		r.publish(func(s *VRRPStatus) { s.State = "Init" })
		go r.loop(ctx)
	}
}

func sameVRRP(a, b *VRRPGroup) bool {
	return a.Priority == b.Priority && a.NoPreempt == b.NoPreempt && a.PreemptDelay == b.PreemptDelay &&
		a.AdvertiseMS == b.AdvertiseMS && slices.Equal(a.Tracks, b.Tracks) && a.Description == b.Description &&
		a.SyncGroup == b.SyncGroup && !vrrpHard(a, b)
}

// stop ends every group: a master resigns (priority 0) and removes its addresses.
func (m *vrrpManager) stop() {
	m.mu.Lock()
	rs := make([]*vrrpRun, 0, len(m.groups))
	for _, r := range m.groups {
		rs = append(rs, r)
	}
	m.groups = map[string]*vrrpRun{}
	m.mu.Unlock()
	for _, r := range rs {
		r.cancel()
	}
	for _, r := range rs {
		<-r.done
	}
	m.sysctl.restoreAll()
}

func (r *vrrpRun) loop(ctx context.Context) {
	defer close(r.done)
	g := r.cfg.Load()
	if g.Shutdown {
		r.publish(func(s *VRRPStatus) { s.State, s.Reason = "Shutdown", "" })
		<-ctx.Done()
		return
	}
	for ctx.Err() == nil {
		err := r.m.serve(ctx, r)
		if ctx.Err() != nil {
			return
		}
		reason := "stopped"
		if err != nil {
			reason = err.Error()
		}
		r.faulted.Store(true)
		r.publish(func(s *VRRPStatus) { s.State, s.Reason, s.MasterAddr = "Fault", reason, "" })
		select {
		case <-ctx.Done():
			return
		case <-time.After(r.m.retry):
		}
	}
}

// publish changes the status and logs state changes.
func (r *vrrpRun) publish(f func(s *VRRPStatus)) {
	g := r.cfg.Load()
	r.mu.Lock()
	old := r.st
	s := r.st
	f(&s)
	s.Interface, s.ID, s.Family, s.VRF = g.Interface, g.ID, g.Family, r.vrf
	if s.VRF == "" {
		s.VRF = "default"
	}
	if s.State != old.State {
		s.LastChange = time.Now()
		if s.State == "Master" {
			s.Transitions++
		}
	}
	r.st = s
	r.mu.Unlock()
	if s.State != old.State {
		r.m.ha.record(s, old.State)
		if f := snmpVRRPHook.Load(); f != nil { // monitoring: vrrpv3NewMaster (snmp_inform.go)
			(*f)(s, old.State)
		}
		callHome.vrrpNote(s, old.State) // monitoring: alerts (callhome_unit.go)
	}
	if s.State != old.State || s.Reason != old.Reason {
		slog.Info("VRRP state", "interface", s.Interface, "group", s.ID, "family", s.Family, "vrf", s.VRF,
			"state", s.State, "was", old.State, "master", s.MasterAddr, "priority", s.EffectivePriority, "reason", s.Reason)
	}
}

func (r *vrrpRun) inState(states ...string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(states, r.st.State)
}

// basePriority is the configured priority less the tracked decrements.
func (r *vrrpRun) basePriority() int {
	g := r.cfg.Load()
	up := r.m.trackUp
	if up == nil {
		up = func(int) bool { return true }
	}
	return effectivePriority(g.priority(), g.Tracks, up)
}

// syncView is what the sync group imposes on r: the lowest priority of its
// members, and whether one of them is in fault (then no member may be master).
func (r *vrrpRun) syncView() (prio int, inhibit bool, why string) {
	g := r.cfg.Load()
	prio = r.basePriority()
	if g.SyncGroup == "" {
		return prio, false, ""
	}
	r.m.mu.Lock()
	var members []*vrrpRun
	for _, o := range r.m.groups {
		if o != r && o.cfg.Load().SyncGroup == g.SyncGroup {
			members = append(members, o)
		}
	}
	r.m.mu.Unlock()
	for _, o := range members {
		prio = min(prio, o.basePriority())
		if o.inState("Fault", "Init", "Shutdown") {
			og := o.cfg.Load()
			inhibit, why = true, fmt.Sprintf("sync group %s: %s group %d %s is down", g.SyncGroup, og.Interface, og.ID, og.Family)
		}
	}
	return prio, inhibit, why
}

// trackStatus lists the tracked objects with their state.
func (r *vrrpRun) trackStatus() []VRRPTrackStatus {
	g := r.cfg.Load()
	var out []VRRPTrackStatus
	for _, t := range g.Tracks {
		up := r.m.trackUp == nil || r.m.trackUp(t.Track)
		out = append(out, VRRPTrackStatus{Track: t.Track, Decrement: t.Decrement, Up: up})
	}
	return out
}

// status lists the groups, filtered by VRF ("" for all).
func (m *vrrpManager) status(vrf string) []VRRPStatus {
	out := []VRRPStatus{}
	if m == nil {
		return out
	}
	m.mu.Lock()
	rs := make([]*vrrpRun, 0, len(m.groups))
	for _, r := range m.groups {
		rs = append(rs, r)
	}
	m.mu.Unlock()
	for _, r := range rs {
		g := r.cfg.Load()
		r.mu.Lock()
		s := r.st
		r.mu.Unlock()
		if vrf != "" && s.VRF != vrf {
			continue
		}
		s.Addresses = nil
		for _, a := range g.virtual() {
			s.Addresses = append(s.Addresses, a.String())
		}
		s.Description, s.Priority, s.Preempt, s.PreemptDelay = g.Description, g.priority(), !g.NoPreempt, g.PreemptDelay
		s.AdvertiseMS, s.VirtualMAC, s.SyncGroup = int(g.advertInterval()/time.Millisecond), g.VirtualMAC, g.SyncGroup
		s.Tracks = r.trackStatus()
		if m.ha.syncSplit != nil && m.ha.syncSplit(g.SyncGroup) {
			s.SyncSplitBrain = true
		}
		if s.EffectivePriority == 0 {
			s.EffectivePriority = r.basePriority()
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b VRRPStatus) int {
		if a.Interface != b.Interface {
			return compareIfnames(a.Interface, b.Interface)
		}
		if a.ID != b.ID {
			return a.ID - b.ID
		}
		if a.Family < b.Family {
			return -1
		}
		if a.Family > b.Family {
			return 1
		}
		return 0
	})
	return out
}

func compareIfnames(a, b string) int {
	switch {
	case ifaceLess(a, b):
		return -1
	case ifaceLess(b, a):
		return 1
	}
	return 0
}

// vrrpOverlaps6 tells whether an IPv6 group of the global table has a global
// address inside a prefix of an interface in a VRF: its local route must then
// move behind the VRF lookup (see vrrp_linux.go).
func vrrpOverlaps6(c *Config, g *VRRPGroup) bool {
	if !g.v6() || c.interfaceVRF(g.Interface) != "" {
		return false
	}
	for _, vip := range g.virtual() {
		if vip.IsLinkLocalUnicast() {
			continue
		}
		for _, ic := range c.Interfaces {
			if ic.VRF == "" {
				continue
			}
			for _, s := range ic.Addresses {
				if p, err := netip.ParsePrefix(s); err == nil && p.Contains(vip) {
					return true
				}
			}
		}
	}
	return false
}

// vrrpSysctls sets arp_ignore and arp_announce on the parents of virtual-MAC
// groups (otherwise the parent answers ARP for the virtual address with its own
// MAC) and puts the old values back when the last such group stops.
type vrrpSysctls struct {
	mu    sync.Mutex
	users map[string]int
	saved map[string][2]string
}

func newVRRPSysctls() *vrrpSysctls {
	return &vrrpSysctls{users: map[string]int{}, saved: map[string][2]string{}}
}

func (s *vrrpSysctls) acquire(dev string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[dev]++
	if s.users[dev] > 1 {
		return nil
	}
	ig, _ := readSysctl("net/ipv4/conf/" + dev + "/arp_ignore")
	an, _ := readSysctl("net/ipv4/conf/" + dev + "/arp_announce")
	s.saved[dev] = [2]string{ig, an}
	if err := writeSysctl("net/ipv4/conf/"+dev+"/arp_ignore", "1"); err != nil {
		return fmt.Errorf("arp_ignore on %s: %w", dev, err)
	}
	if err := writeSysctl("net/ipv4/conf/"+dev+"/arp_announce", "2"); err != nil {
		return fmt.Errorf("arp_announce on %s: %w", dev, err)
	}
	return nil
}

func (s *vrrpSysctls) release(dev string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users[dev] == 0 {
		return
	}
	s.users[dev]--
	if s.users[dev] > 0 {
		return
	}
	delete(s.users, dev)
	if v, ok := s.saved[dev]; ok {
		if v[0] != "" {
			_ = writeSysctl("net/ipv4/conf/"+dev+"/arp_ignore", v[0])
		}
		if v[1] != "" {
			_ = writeSysctl("net/ipv4/conf/"+dev+"/arp_announce", v[1])
		}
		delete(s.saved, dev)
	}
}

func (s *vrrpSysctls) restoreAll() {
	s.mu.Lock()
	devs := make([]string, 0, len(s.users))
	for d := range s.users {
		devs = append(devs, d)
	}
	s.mu.Unlock()
	for _, d := range devs {
		for range 1000 {
			s.mu.Lock()
			n := s.users[d]
			s.mu.Unlock()
			if n == 0 {
				break
			}
			s.release(d)
		}
	}
}

// readSysctl reads a value under /proc/sys.
func readSysctl(path string) (string, error) {
	b, err := os.ReadFile("/proc/sys/" + path)
	return strings.TrimSpace(string(b)), err
}
