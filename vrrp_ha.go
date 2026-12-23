package main

// High-availability additions to VRRP: "vrrp delay minimum N reload M" (hold a
// group back after the router starts or its interface returns), split-brain
// detection (another master keeps advertising while this router is master), the
// transition hook that lets conntrack synchronisation commit its connections
// before the addresses move, and the history of state changes "show redundancy"
// lists.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// vrrpBoot is when the router started: "vrrp delay reload" counts from it.
var vrrpBoot = time.Now()

// VRRPTransition is one state change of a group.
type VRRPTransition struct {
	Time      time.Time `json:"time"`
	Protocol  string    `json:"protocol,omitempty"` // "HSRP", or "" for VRRP
	Interface string    `json:"interface"`
	ID        int       `json:"id"`
	Family    string    `json:"family"`
	VRF       string    `json:"vrf"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Reason    string    `json:"reason,omitempty"`
}

const vrrpHistoryLen = 32

// vrrpHA is the manager's part of the HA additions.
type vrrpHA struct {
	mu     sync.Mutex
	delays map[string]VRRPDelay
	hist   []VRRPTransition
	// onTransition is called synchronously when a group takes its addresses
	// (master true, before it does) or gives them up (after).
	onTransition func(syncGroup string, master bool)
	// syncSplit tells whether conntrack sync sees a split brain for a sync group.
	syncSplit func(syncGroup string) bool
}

func (h *vrrpHA) configure(c *Config) {
	d := map[string]VRRPDelay{}
	if c.Redundancy != nil {
		for _, x := range c.Redundancy.VRRPDelays {
			d[x.Interface] = x
		}
	}
	h.mu.Lock()
	h.delays = d
	h.mu.Unlock()
}

func (h *vrrpHA) delay(iface string) VRRPDelay {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.delays[iface]
}

func (h *vrrpHA) record(s VRRPStatus, from string) {
	if from == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hist = append(h.hist, VRRPTransition{Time: s.LastChange, Protocol: s.Protocol, Interface: s.Interface, ID: s.ID, Family: s.Family,
		VRF: s.VRF, From: from, To: s.State, Reason: s.Reason})
	if len(h.hist) > vrrpHistoryLen {
		h.hist = slices.Delete(h.hist, 0, len(h.hist)-vrrpHistoryLen)
	}
}

func (h *vrrpHA) history() []VRRPTransition {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.hist)
}

// holdFor is how long a group must still wait before it takes part: the rest of
// the reload delay, or the minimum delay after a fault.
func (r *vrrpRun) holdFor(now time.Time) (time.Duration, string) {
	d := r.m.ha.delay(r.cfg.Load().Interface)
	wait, reloading := fhrpHold(now, d.Minimum, d.Reload, r.faulted.Load())
	switch {
	case wait <= 0:
		return 0, ""
	case reloading:
		return wait, "vrrp delay reload"
	}
	return wait, "vrrp delay minimum"
}

// hold waits out the delays, in state Init.
func (r *vrrpRun) hold(ctx context.Context) error {
	wait, why := r.holdFor(time.Now())
	r.faulted.Store(false)
	if wait <= 0 {
		return nil
	}
	r.publish(func(s *VRRPStatus) {
		s.State, s.Reason, s.MasterAddr = "Init", fmt.Sprintf("%s: %s", why, wait.Round(time.Second)), ""
	})
	return fhrpWait(ctx, wait)
}

// becoming runs the transition hook before the group takes its addresses.
func (r *vrrpRun) becoming() { r.took(&r.m.ha, r.cfg.Load().SyncGroup) }

// resigned runs the transition hook after the group gave its addresses up.
func (r *vrrpRun) resigned() { r.gave(&r.m.ha, r.cfg.Load().SyncGroup) }

// groupMaster tells whether a group of the sync group ("": any group) holds its addresses.
func (m *vrrpManager) groupMaster(syncGroup string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.groups {
		if (syncGroup == "" || r.cfg.Load().SyncGroup == syncGroup) && r.master.Load() {
			return true
		}
	}
	return false
}

// vrrpSplit notices another master that keeps advertising while this router is
// master: three advertisements, each within window of the one before. RFC 9568
// makes the master of lower priority give way at the first advertisement it
// hears, so this only lasts when the other router does not hear this one (a
// one-way link failure, a filter, a misconfiguration): both answer for the
// addresses, and stateful traffic breaks.
type vrrpSplit struct {
	last   time.Time
	n      int
	active bool
	events int
}

// fhrpNamed is a group of either protocol, for the log.
type fhrpNamed interface {
	logName() (proto string, attrs []any)
}

func (r *vrrpRun) logName() (string, []any) {
	g := r.cfg.Load()
	return "VRRP", []any{"interface", g.Interface, "group", g.ID, "family", g.Family}
}

func (d *vrrpSplit) foreign(now time.Time, window time.Duration, r fhrpNamed, from netip.Addr) {
	if d.last.IsZero() || now.Sub(d.last) > window {
		d.n = 0
	}
	d.n++
	d.last = now
	if !d.active && d.n >= 3 {
		d.active = true
		d.events++
		if r != nil {
			proto, attrs := r.logName()
			slog.Warn(proto+" split brain: another master advertises while this router is master", append(attrs, "other", from)...)
		}
	}
}

func (d *vrrpSplit) tick(now time.Time, window time.Duration, r fhrpNamed) {
	if d.active && now.Sub(d.last) > window {
		d.active, d.n = false, 0
		if r != nil {
			proto, attrs := r.logName()
			slog.Info(proto+" split brain over", attrs...)
		}
	}
}

// vrrpVirtual tells whether a is a virtual address of a VRRP or HSRP group. NAT leaves
// such an address to VRRP (nat.go): the master holds it, and a proxy ARP entry
// on the backup would answer for it too.
func vrrpVirtual(c *Config, a netip.Addr) bool {
	for i := range c.VRRP {
		if slices.Contains(c.VRRP[i].virtual(), a) {
			return true
		}
	}
	for i := range c.HSRP {
		if slices.Contains(c.HSRP[i].virtual(c.hsrpV2(c.HSRP[i].Interface)), a) {
			return true
		}
	}
	return false
}
