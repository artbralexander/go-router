package main

// The HSRP runtime: one goroutine per group (hsrpServe, hsrp_linux.go), the manager
// that the reconciler unit configures, groups that follow another one, authentication,
// and the status the API shows.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// HSRPStatus is one group as "show standby" and /api/hsrp report it.
type HSRPStatus struct {
	Interface         string            `json:"interface"`
	ID                int               `json:"id"`
	Family            string            `json:"family"`
	VRF               string            `json:"vrf"`
	Version           int               `json:"version"`
	State             string            `json:"state"` // Init, Learn, Listen, Speak, Standby, Active
	Reason            string            `json:"reason,omitempty"`
	Address           string            `json:"address,omitempty"`
	Learned           bool              `json:"learned,omitempty"` // the address comes from the active router
	Secondary         []string          `json:"secondary,omitempty"`
	Priority          int               `json:"priority"`           // configured
	EffectivePriority int               `json:"effective_priority"` // after track decrements
	Preempt           bool              `json:"preempt"`
	DelayMin          int               `json:"preempt_delay_minimum,omitempty"`
	DelayReload       int               `json:"preempt_delay_reload,omitempty"`
	DelaySync         int               `json:"preempt_delay_sync,omitempty"`
	HelloMS           int               `json:"hello_ms"` // in use
	HoldMS            int               `json:"hold_ms"`
	NextHelloMS       int               `json:"next_hello_ms,omitempty"`
	Auth              string            `json:"authentication"` // text, md5 key-string, md5 key-chain NAME
	Local             string            `json:"local_address,omitempty"`
	Active            *HSRPPeerStatus   `json:"active,omitempty"`
	Standby           *HSRPPeerStatus   `json:"standby,omitempty"`
	MAC               string            `json:"mac,omitempty"` // the MAC the addresses answer with
	VirtualMAC        bool              `json:"virtual_mac"`   // it is the group's, not the interface's
	Name              string            `json:"name"`
	Follow            string            `json:"follow,omitempty"`
	Tracks            []HSRPTrackStatus `json:"tracks,omitempty"`
	Changes           int               `json:"state_changes"`
	Transitions       int               `json:"active_transitions"`
	LastChange        time.Time         `json:"last_change"`
	Sent              uint64            `json:"messages_sent"`
	Received          uint64            `json:"messages_received"`
	BadAuth           uint64            `json:"bad_authentication"`
	SplitBrain        bool              `json:"split_brain,omitempty"`
	SplitBrains       int               `json:"split_brains,omitempty"`
}

// HSRPPeerStatus is the active or standby router.
type HSRPPeerStatus struct {
	Address   string `json:"address"`
	Local     bool   `json:"local,omitempty"`
	Priority  int    `json:"priority"`
	ExpiresMS int    `json:"expires_ms,omitempty"`
}

type HSRPTrackStatus struct {
	Track     int  `json:"track"`
	Decrement int  `json:"decrement,omitempty"`
	Shutdown  bool `json:"shutdown,omitempty"`
	Up        bool `json:"up"`
}

// hsrpSpec is what a running group works from.
type hsrpSpec struct {
	HSRPGroup
	V2         bool
	UseBIA     bool
	Delay      HSRPDelay
	VRF        string
	MainLocal6 bool // overlapsVRF6
}

// hsrpSpecs lists the groups of a configuration that can run.
func hsrpSpecs(c *Config) []hsrpSpec {
	var out []hsrpSpec
	for i := range c.HSRP {
		g := c.HSRP[i]
		g.Secondary, g.Tracks = slices.Clone(g.Secondary), slices.Clone(g.Tracks)
		ic := c.hsrpIface(g.Interface)
		out = append(out, hsrpSpec{HSRPGroup: g, V2: ic.Version == 2, UseBIA: ic.UseBIA, Delay: ic.delay(),
			VRF: c.interfaceVRF(g.Interface), MainLocal6: overlapsVRF6(c, g.Interface, g.virtual(ic.Version == 2))})
	}
	return out
}

// hard tells whether two versions of a group differ in what needs it restarted.
func (s *hsrpSpec) hard(n *hsrpSpec) bool {
	return s.Family != n.Family || s.Address != n.Address || !slices.Equal(s.Secondary, n.Secondary) || s.MAC != n.MAC ||
		s.Follow != n.Follow || s.V2 != n.V2 || s.UseBIA != n.UseBIA || s.VRF != n.VRF || s.MainLocal6 != n.MainLocal6
}

type hsrpRun struct {
	fhrpRun
	m      *hsrpManager
	cfg    atomic.Pointer[hsrpSpec]
	state  atomic.Int32 // for the groups that follow this one
	served atomic.Bool  // it took part before: the reload preempt delay is over

	mu       sync.Mutex
	st       HSRPStatus
	oldKey   string // the key string before the last change, accepted until oldUntil
	oldUntil time.Time
}

type hsrpManager struct {
	ctx     context.Context
	trackUp func(id int) bool
	syncing func() bool // conntrack sync still waits for the peer's table
	serve   func(ctx context.Context, r *hsrpRun) error
	retry   time.Duration

	mu     sync.Mutex
	groups map[string]*hsrpRun

	ha vrrpHA // transition hook and history (vrrp_ha.go)
}

func newHSRPManager(ctx context.Context, trackUp func(int) bool) *hsrpManager {
	return &hsrpManager{ctx: ctx, trackUp: trackUp, serve: hsrpServe, retry: time.Second, groups: map[string]*hsrpRun{}}
}

// configure starts, updates and stops groups to match c.
func (m *hsrpManager) configure(c *Config) {
	want := map[string]*hsrpSpec{}
	for _, s := range hsrpSpecs(c) {
		want[s.key()] = &s
	}
	m.mu.Lock()
	var stop []*fhrpRun
	for k, r := range m.groups {
		if n := want[k]; n == nil || r.cfg.Load().hard(n) {
			stop = append(stop, &r.fhrpRun)
			delete(m.groups, k)
		}
	}
	m.mu.Unlock()
	stopRuns(stop)
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, n := range want {
		if r := m.groups[k]; r != nil {
			old := r.cfg.Load()
			if reflect.DeepEqual(old, n) {
				continue
			}
			if old.AuthKey != n.AuthKey {
				r.mu.Lock()
				r.oldKey, r.oldUntil = old.AuthKey, time.Now().Add(time.Duration(n.AuthTimeout)*time.Second)
				r.mu.Unlock()
			}
			r.cfg.Store(n)
			slog.Info("HSRP group updated", "interface", n.Interface, "group", n.ID)
			continue
		}
		r := &hsrpRun{m: m}
		r.done = make(chan struct{})
		r.cfg.Store(n)
		var ctx context.Context
		ctx, r.cancel = context.WithCancel(m.ctx)
		m.groups[k] = r
		reason := ""
		if n.Family == "" {
			reason = "no virtual IP address"
		}
		r.publish(hsrpInit, reason, nil)
		go r.loop(ctx)
	}
}

// stop ends every group: an active router resigns and removes its addresses.
func (m *hsrpManager) stop() {
	m.mu.Lock()
	rs := make([]*fhrpRun, 0, len(m.groups))
	for _, r := range m.groups {
		rs = append(rs, &r.fhrpRun)
	}
	m.groups = map[string]*hsrpRun{}
	m.mu.Unlock()
	stopRuns(rs)
}

func (r *hsrpRun) loop(ctx context.Context) {
	defer close(r.done)
	if g := r.cfg.Load(); g.Family == "" {
		<-ctx.Done()
		return
	}
	r.supervise(ctx, r.m.retry, func() error { return r.m.serve(ctx, r) }, func(reason string) {
		r.publish(hsrpInit, reason, func(s *HSRPStatus) { s.Active, s.Standby = nil, nil })
	})
}

// hold waits out "standby delay".
func (r *hsrpRun) hold(ctx context.Context) error {
	g := r.cfg.Load()
	wait, reloading := fhrpHold(time.Now(), g.Delay.Minimum, g.Delay.Reload, r.faulted.Load())
	r.faulted.Store(false)
	if wait <= 0 {
		return nil
	}
	why := "minimum"
	if reloading {
		why = "reload"
	}
	r.publish(hsrpInit, fmt.Sprintf("standby delay %s: %s", why, wait.Round(time.Second)), nil)
	return fhrpWait(ctx, wait)
}

func (r *hsrpRun) logName() (string, []any) {
	g := r.cfg.Load()
	return "HSRP", []any{"interface", g.Interface, "group", g.ID, "family", g.Family}
}

// publish sets the state and the reason for it, and logs changes.
func (r *hsrpRun) publish(state int, reason string, f func(s *HSRPStatus)) {
	g := r.cfg.Load()
	r.state.Store(int32(state))
	r.mu.Lock()
	old := r.st
	s := r.st
	if f != nil {
		f(&s)
	}
	s.State, s.Reason = hsrpStateNames[state], reason
	s.Interface, s.ID, s.Family, s.VRF = g.Interface, g.ID, g.Family, g.VRF
	if s.VRF == "" {
		s.VRF = "default"
	}
	changed := s.State != old.State
	if changed {
		s.LastChange = time.Now()
		if old.State != "" {
			s.Changes++
		}
		if state == hsrpActive {
			s.Transitions++
		}
	}
	r.st = s
	r.mu.Unlock()
	if changed {
		v := s.vrrp()
		was := HSRPStatus{State: old.State}
		r.m.ha.record(v, old.State)
		// alerts: only what VRRP reports too, a router that starts or stops forwarding
		callHome.vrrpNote(v, was.vrrp().State)
	}
	if changed || s.Reason != old.Reason {
		active := ""
		if s.Active != nil {
			active = s.Active.Address
		}
		slog.Info("HSRP state", "interface", s.Interface, "group", s.ID, "family", s.Family, "vrf", s.VRF,
			"state", s.State, "was", old.State, "active", active, "priority", s.EffectivePriority, "reason", s.Reason)
	}
}

// vrrp is the group in the terms of the summary that both protocols share ("show
// redundancy", alerts).
func (s HSRPStatus) vrrp() VRRPStatus {
	v := VRRPStatus{Protocol: "HSRP", Interface: s.Interface, ID: s.ID, Family: s.Family, VRF: s.VRF, State: s.State, Reason: s.Reason,
		Version: s.Version, Addresses: []string{}, Priority: s.Priority, EffectivePriority: s.EffectivePriority, Preempt: s.Preempt, AdvertiseMS: s.HelloMS,
		Local: s.Local, VirtualMAC: s.VirtualMAC, MAC: s.MAC, SyncGroup: s.Name, LastChange: s.LastChange, Transitions: s.Transitions,
		AdvertsSent: s.Sent, AdvertsReceived: s.Received, SplitBrain: s.SplitBrain, SplitBrains: s.SplitBrains}
	if s.Follow != "" {
		v.SyncGroup = s.Follow
	}
	if s.Address != "" {
		v.Addresses = append(v.Addresses, s.Address)
	}
	v.Addresses = append(v.Addresses, s.Secondary...)
	if s.Active != nil {
		v.MasterAddr = s.Active.Address
	}
	return v
}

// leader is the running group that r follows, or nil.
func (r *hsrpRun) leader() *hsrpRun {
	name := r.cfg.Load().Follow
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	for _, o := range r.m.groups {
		if g := o.cfg.Load(); o != r && g.Follow == "" && g.name() == name {
			return o
		}
	}
	return nil
}

// priority is the priority in effect and the tracked object that shuts the group down.
func (r *hsrpRun) priority() (prio, shutBy int) {
	g := r.cfg.Load()
	up := r.m.trackUp
	if up == nil {
		up = func(int) bool { return true }
	}
	return hsrpPriority(g.priority(), g.Tracks, up)
}

// signer is how the group's messages are authenticated now.
func (r *hsrpRun) signer(now time.Time) (hsrpSigner, error) {
	g := r.cfg.Load()
	switch {
	case g.AuthKey != "":
		return hsrpSigner{md5: true, key: g.AuthKey}, nil
	case g.AuthChain != "":
		if c, ok := lookupKeyChain(g.AuthChain); ok {
			if k, ok := c.sendKey(now); ok {
				return hsrpSigner{md5: true, keyID: uint32(k.ID), key: k.KeyString}, nil
			}
		}
		return hsrpSigner{}, fmt.Errorf("key chain %s has no key to send with", g.AuthChain)
	}
	return hsrpSigner{text: orStr(g.AuthText, hsrpDefaultText)}, nil
}

// authentic tells whether the message m, received as b, has the group's authentication.
func (r *hsrpRun) authentic(now time.Time, m *hsrpMsg, b []byte) bool {
	g := r.cfg.Load()
	switch {
	case g.AuthKey != "":
		if m.signedWith(b, g.AuthKey) {
			return true
		}
		r.mu.Lock()
		old, until := r.oldKey, r.oldUntil
		r.mu.Unlock()
		return old != "" && now.Before(until) && m.signedWith(b, old)
	case g.AuthChain != "":
		c, ok := lookupKeyChain(g.AuthChain)
		if !ok || !m.md5 {
			return false
		}
		k, ok := c.acceptKey(int(m.keyID), now)
		return ok && m.signedWith(b, k.KeyString)
	}
	if m.md5 {
		return false
	}
	// a version 2 message without the text TLV has the default text
	return m.text == orStr(g.AuthText, hsrpDefaultText) || m.v2 && !m.hasTxt && g.AuthText == ""
}

// groupMaster tells whether a group of that name ("": any) is active.
func (m *hsrpManager) groupMaster(name string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.groups {
		if (name == "" || r.cfg.Load().syncName() == name) && r.master.Load() {
			return true
		}
	}
	return false
}

// status lists the groups, filtered by VRF ("" for all).
func (m *hsrpManager) status(vrf string) []HSRPStatus {
	out := []HSRPStatus{}
	if m == nil {
		return out
	}
	m.mu.Lock()
	rs := make([]*hsrpRun, 0, len(m.groups))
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
		s.Version = 1
		if g.V2 {
			s.Version = 2
		}
		if a := g.primary(g.V2); a.IsValid() && g.Family != "" {
			s.Address, s.Learned = a.String(), false
		}
		s.Secondary = g.Secondary
		s.Priority, s.Preempt = g.priority(), g.Preempt
		s.DelayMin, s.DelayReload, s.DelaySync = g.DelayMin, g.DelayReload, g.DelaySync
		s.Name, s.Follow = g.name(), g.Follow
		switch {
		case g.AuthKey != "":
			s.Auth = "md5 key-string"
		case g.AuthChain != "":
			s.Auth = "md5 key-chain " + g.AuthChain
		default:
			s.Auth = "text"
		}
		if s.HelloMS == 0 {
			hello, hold := hsrpDefaultHello, hsrpDefaultHold
			if g.HelloMS > 0 {
				hello, hold = time.Duration(g.HelloMS)*time.Millisecond, time.Duration(g.HoldMS)*time.Millisecond
			}
			s.HelloMS, s.HoldMS = int(hello/time.Millisecond), int(hold/time.Millisecond)
		}
		s.Tracks = nil
		for _, t := range g.Tracks {
			ts := HSRPTrackStatus{Track: t.Track, Shutdown: t.Shutdown, Up: m.trackUp == nil || m.trackUp(t.Track)}
			if !t.Shutdown {
				ts.Decrement = t.decrement()
			}
			s.Tracks = append(s.Tracks, ts)
		}
		s.EffectivePriority, _ = r.priority()
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b HSRPStatus) int {
		if a.Interface != b.Interface {
			return compareIfnames(a.Interface, b.Interface)
		}
		return a.ID - b.ID
	})
	return out
}

// redundancy lists the groups for "show redundancy".
func (m *hsrpManager) redundancy() []VRRPStatus {
	var out []VRRPStatus
	for _, s := range m.status("") {
		out = append(out, s.vrrp())
	}
	return out
}

func hsrpPeerStatus(now time.Time, p hsrpPeer, local netip.Addr) *HSRPPeerStatus {
	if !p.addr.IsValid() {
		return nil
	}
	s := &HSRPPeerStatus{Address: p.addr.String(), Local: p.addr == local, Priority: p.prio}
	if !s.Local {
		s.ExpiresMS = int(max(p.until.Sub(now), 0) / time.Millisecond)
	}
	return s
}

// hsrpUnit adds the "hsrp" unit (called from haUnits).
func (r *Router) hsrpUnit(old, target *Config, add func(*unit) *unit, vrfDep func(*Config, string) []string) {
	deps := func(c *Config) []string {
		if c == nil {
			return nil
		}
		var out []string
		for _, g := range c.HSRP {
			out = append(out, vrfDep(c, g.Interface)...)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	add(&unit{name: "hsrp", class: classProtocol, deps: append(deps(old), deps(target)...),
		spec: func(c *Config) any {
			if len(c.HSRP) == 0 {
				return nil
			}
			return hsrpSpecs(c)
		},
		start: func(c *Config) error {
			cleanHSRP()
			m := newHSRPManager(r.ctx, func(id int) bool { return r.tracker().Up(id) })
			h := r.haState()
			r.fhrpHooks(&m.ha) // conntrack sync (ctsync_unit.go)
			m.syncing = func() bool {
				s := h.syncEngine()
				return s != nil && !s.status().Synced
			}
			h.mu.Lock()
			h.hsrp = m
			h.mu.Unlock()
			r.onStop("hsrp", func() {
				m.stop()
				h.mu.Lock()
				h.hsrp = nil
				h.mu.Unlock()
			})
			m.configure(c)
			return nil
		},
		update: func(_, c *Config) error {
			m := r.haState().hsrp
			if m == nil {
				return fmt.Errorf("hsrp is not running")
			}
			m.configure(c)
			return nil
		}})
}
