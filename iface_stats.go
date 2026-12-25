package main

import (
	"context"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Interface statistics the kernel does not keep: counters cleared with "clear counters"
// (an offset per device, since kernel counters cannot be reset), input and output
// rates averaged over five minutes, and link state history (last change, flap count),
// fed by rtnetlink link notifications (iface_mon_linux.go) and a periodic sample.

const (
	rateWindow   = 5 * time.Minute
	rateInterval = 10 * time.Second
)

// ifCounters are the counters "clear counters" resets.
type ifCounters struct {
	RxPackets, RxBytes, RxErrors, RxDropped uint64
	TxPackets, TxBytes, TxErrors, TxDropped uint64
	RxCRC, RxFrame, RxOver, RxMulticast     uint64
	Collisions                              uint64
}

func countersOf(v *ifaceView) ifCounters {
	return ifCounters{v.RxPackets, v.RxBytes, v.RxErrors, v.RxDropped, v.TxPackets, v.TxBytes, v.TxErrors, v.TxDropped,
		v.RxCRCErrors, v.RxFrameErrors, v.RxOverErrors, v.RxMulticast, v.Collisions}
}

func (o ifCounters) sub(v *ifaceView) bool {
	cur := countersOf(v)
	// a counter below its offset: the device was reset or recreated
	if cur.RxPackets < o.RxPackets || cur.TxPackets < o.TxPackets || cur.RxBytes < o.RxBytes || cur.TxBytes < o.TxBytes {
		return false
	}
	d := func(a, b uint64) uint64 {
		if a < b {
			return 0
		}
		return a - b
	}
	v.RxPackets, v.RxBytes, v.RxErrors, v.RxDropped = d(cur.RxPackets, o.RxPackets), d(cur.RxBytes, o.RxBytes), d(cur.RxErrors, o.RxErrors), d(cur.RxDropped, o.RxDropped)
	v.TxPackets, v.TxBytes, v.TxErrors, v.TxDropped = d(cur.TxPackets, o.TxPackets), d(cur.TxBytes, o.TxBytes), d(cur.TxErrors, o.TxErrors), d(cur.TxDropped, o.TxDropped)
	v.RxCRCErrors, v.RxFrameErrors, v.RxOverErrors, v.RxMulticast = d(cur.RxCRC, o.RxCRC), d(cur.RxFrame, o.RxFrame), d(cur.RxOver, o.RxOver), d(cur.RxMulticast, o.RxMulticast)
	v.Collisions = d(cur.Collisions, o.Collisions)
	return true
}

type rateSample struct {
	at                 time.Time
	rxB, txB, rxP, txP uint64
	index              int
}

type linkHistory struct {
	index      int
	up         bool // operationally up (carrier)
	admin      bool
	known      bool
	lastChange time.Time
	eventAt    time.Time // the last link notification: newer than a sample begun before it
	flaps      int
}

type offset struct {
	index int
	at    time.Time
	c     ifCounters
}

type ifStatsStore struct {
	mu      sync.Mutex
	now     func() time.Time
	offsets map[string]offset
	samples map[string][]rateSample
	links   map[string]*linkHistory
	started time.Time
}

func newIfStats(now func() time.Time) *ifStatsStore {
	return &ifStatsStore{now: now, offsets: map[string]offset{}, samples: map[string][]rateSample{},
		links: map[string]*linkHistory{}, started: now()}
}

var ifStats = newIfStats(time.Now)

// linkWatchers are told of every change of a link's state that the link monitor
// sees, as it sees it: parts that put routes through a link (multi-WAN) act at once
// instead of at their next poll. The kernel drops IPv4 routes through a link that
// goes down, so until they are written again a socket bound to the returned link
// (a probe) sends on-link and fails.
var linkWatchers struct {
	mu   sync.Mutex
	next int
	fns  map[int]func(name string, up bool)
}

// watchLinks calls f on every link state change (up: operationally up). f runs
// with the link monitor's state locked: it must not block. The returned function
// stops the calls.
func watchLinks(f func(name string, up bool)) (cancel func()) {
	linkWatchers.mu.Lock()
	defer linkWatchers.mu.Unlock()
	if linkWatchers.fns == nil {
		linkWatchers.fns = map[int]func(string, bool){}
	}
	id := linkWatchers.next
	linkWatchers.next++
	linkWatchers.fns[id] = f
	return func() {
		linkWatchers.mu.Lock()
		defer linkWatchers.mu.Unlock()
		delete(linkWatchers.fns, id)
	}
}

func notifyLinkWatchers(name string, up bool) {
	linkWatchers.mu.Lock()
	defer linkWatchers.mu.Unlock()
	for _, f := range linkWatchers.fns {
		f(name, up)
	}
}

// clear remembers the current counters of the named interfaces (all if names is nil)
// as the new zero.
func (s *ifStatsStore) clear(views []ifaceView, name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for i := range views {
		v := &views[i]
		if name != "" && v.Name != name {
			continue
		}
		s.offsets[v.Name] = offset{index: v.Index, at: s.now(), c: countersOf(v)}
		n++
	}
	return n
}

// sample records the raw counters for the rates.
func (s *ifStatsStore) sample(views []ifaceView) { s.sampleSince(views, s.now()) }

// sampleSince is sample for views that were read from began on.
func (s *ifStatsStore) sampleSince(views []ifaceView, began time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	seen := map[string]bool{}
	for _, v := range views {
		seen[v.Name] = true
		l := s.samples[v.Name]
		if len(l) > 0 && l[len(l)-1].index != v.Index {
			l = nil // recreated
		}
		l = append(l, rateSample{at: now, rxB: v.RxBytes, txB: v.TxBytes, rxP: v.RxPackets, txP: v.TxPackets, index: v.Index})
		for len(l) > 1 && now.Sub(l[1].at) >= rateWindow {
			l = l[1:]
		}
		s.samples[v.Name] = l
		if h := s.links[v.Name]; h == nil || h.index != v.Index || h.eventAt.Before(began) {
			s.observeLocked(v.Name, v.Index, v.Up, operUp(v.Oper), false)
		}
	}
	for n := range s.samples {
		if !seen[n] {
			delete(s.samples, n)
		}
	}
}

func operUp(oper string) bool { return oper == "up" || oper == "unknown" || oper == "" }

// observe notes a device's state, from a link notification or a sample, and logs a
// change.
func (s *ifStatsStore) observe(name string, index int, admin, up bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observeLocked(name, index, admin, up, true)
}

func (s *ifStatsStore) observeLocked(name string, index int, admin, up, event bool) {
	h := s.links[name]
	if h == nil || h.index != index {
		h = &linkHistory{index: index}
		s.links[name] = h
	}
	if event {
		h.eventAt = s.now()
	}
	up = up && admin
	if !h.known {
		h.known, h.up, h.admin = true, up, admin
		return
	}
	if h.admin != admin {
		h.admin = admin
		if admin {
			slog.Info("interface state changed: administratively up", "interface", name)
		} else {
			slog.Info("interface state changed: administratively down", "interface", name)
		}
	}
	if h.up == up {
		return
	}
	h.up = up
	h.lastChange = s.now()
	if !up && admin {
		h.flaps++ // the link went down by itself, not by "shutdown"
	}
	state := "down"
	if up {
		state = "up"
	}
	slog.Info("link state changed", "interface", name, "state", state, "flaps", h.flaps)
	notifyLinkWatchers(name, up)
	if f := snmpLinkHook.Load(); f != nil { // monitoring: linkUp/linkDown traps (snmp_agent.go)
		(*f)(name, index, admin, up)
	}
}

func (s *ifStatsStore) forget(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.links, name)
}

// decorate subtracts the cleared counters and adds rates and link history.
func (s *ifStatsStore) decorate(views []ifaceView) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for i := range views {
		v := &views[i]
		if l := s.samples[v.Name]; len(l) > 1 && l[0].index == v.Index {
			a, b := l[0], l[len(l)-1]
			if dt := b.at.Sub(a.at).Seconds(); dt > 0 && b.rxB >= a.rxB && b.txB >= a.txB && b.rxP >= a.rxP && b.txP >= a.txP {
				v.InBitsPerSec = uint64(float64(b.rxB-a.rxB) * 8 / dt)
				v.OutBitsPerSec = uint64(float64(b.txB-a.txB) * 8 / dt)
				v.InPktsPerSec = uint64(float64(b.rxP-a.rxP) / dt)
				v.OutPktsPerSec = uint64(float64(b.txP-a.txP) / dt)
			}
		}
		if o, ok := s.offsets[v.Name]; ok {
			if o.index == v.Index && o.c.sub(v) {
				v.Cleared, v.ClearedSecs = true, int64(now.Sub(o.at).Seconds())
			} else {
				delete(s.offsets, v.Name)
			}
		}
		if h := s.links[v.Name]; h != nil && h.index == v.Index {
			v.Flaps = h.flaps
			if !h.lastChange.IsZero() {
				v.LinkChanged, v.LastChangeSecs = true, int64(now.Sub(h.lastChange).Seconds())
			}
		}
	}
}

// runIfStats samples the counters and follows the kernel's link notifications.
// onLink, when set, hears whether the interface of each notification is up (backup paths
// and BGP fast-external-fallover, bgp_fallover.go). Reading the counters of all interfaces
// can take a second on a loaded machine, so notifications do not wait for it.
func runIfStats(ctx context.Context, views func() ([]ifaceView, error), onLink func(index int, up bool)) {
	events := make(chan linkEvent, 64)
	go func() {
		if err := readLinkEvents(ctx, events); err != nil && ctx.Err() == nil {
			slog.Debug("link monitor: no link notifications, sampling only", "err", err)
		}
	}()
	followIfStats(ctx, ifStats, events, views, onLink)
}

func followIfStats(ctx context.Context, st *ifStatsStore, events <-chan linkEvent, views func() ([]ifaceView, error), onLink func(index int, up bool)) {
	tick := time.NewTicker(rateInterval)
	defer tick.Stop()
	var sampler sync.WaitGroup
	defer sampler.Wait()
	sampler.Add(1)
	go func() {
		defer sampler.Done()
		for {
			began := st.now()
			if vs, err := views(); err == nil {
				st.sampleSince(vs, began)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-events:
			if onLink != nil {
				onLink(ev.index, !ev.gone && ev.admin && ev.up)
			}
			if ev.gone {
				st.forget(ev.name)
				continue
			}
			st.observe(ev.name, ev.index, ev.admin, ev.up)
		}
	}
}

// linkEvent is one rtnetlink link notification.
type linkEvent struct {
	name      string
	index     int
	admin, up bool
	gone      bool
}

// fillLinkDetails adds the error counters and the link settings a port runs with.
func fillLinkDetails(v *ifaceView) {
	base := "/sys/class/net/" + v.Name + "/statistics/"
	rd := func(name string) uint64 {
		b, err := os.ReadFile(base + name)
		if err != nil {
			return 0
		}
		n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return n
	}
	v.RxCRCErrors, v.RxFrameErrors, v.RxOverErrors = rd("rx_crc_errors"), rd("rx_frame_errors"), rd("rx_over_errors")
	v.RxMulticast, v.Collisions = rd("multicast"), rd("collisions")
	if s, err := ethtoolGet(v.Name); err == nil {
		if s.speedKnown() {
			v.Speed = int(s.Speed)
		}
		v.Duplex = s.duplexName()
		v.Autoneg = s.Autoneg == 1
	}
	v.LinkNote = kernelLinks.note(v.Name)
}
