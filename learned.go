package main

import (
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Addresses the router assigns by itself: from a DHCP lease, a delegated prefix ("ipv6
// address dhcp-pd") or a general prefix. They are not in the configuration, so whoever
// needs all addresses of an interface asks here: VPP, which must own the address of a port
// it forwards, and applyIfaces, which puts back what a new device (VPP was restarted) or a
// change of VRF lost. An address leaves with its lifetime, as in the kernel.

type learnedAddr struct {
	Iface string
	Addr  netip.Prefix
}

type learnedLife struct {
	valid, pref time.Time // zero: forever
	timer       *time.Timer
}

type learnedAddrs struct {
	mu     sync.Mutex
	m      map[learnedAddr]*learnedLife
	set    func(iface string, p netip.Prefix, valid, pref uint32) error
	del    func(iface string, p netip.Prefix) error
	now    func() time.Time
	notify func(iface string, addrs []netip.Prefix) // the addresses of an interface changed
}

func newLearnedAddrs(d *vppDP) *learnedAddrs {
	return &learnedAddrs{m: map[learnedAddr]*learnedLife{}, set: addrReplace, del: addrDelete, now: time.Now, notify: d.setLearned}
}

// replace sets or refreshes an address, as addrReplace does: a valid lifetime of 0 is forever.
func (l *learnedAddrs) replace(iface string, p netip.Prefix, valid, pref uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.set(iface, p, valid, pref); err != nil {
		return err
	}
	k, at := learnedAddr{iface, p}, l.now()
	old := l.m[k]
	if old != nil && old.timer != nil {
		old.timer.Stop()
	}
	life := &learnedLife{}
	if valid != 0 && valid != math.MaxUint32 {
		d := time.Duration(valid) * time.Second
		life.valid, life.pref = at.Add(d), at.Add(time.Duration(pref)*time.Second)
		life.timer = time.AfterFunc(d, func() { l.expire(k, life) })
	}
	l.m[k] = life
	if old == nil {
		l.tell(iface)
	}
	return nil
}

func (l *learnedAddrs) remove(iface string, p netip.Prefix) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.del(iface, p)
	l.drop(learnedAddr{iface, p})
	return err
}

// expire forgets an address whose lifetime ended without a renewal; the kernel removed it.
func (l *learnedAddrs) expire(k learnedAddr, life *learnedLife) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m[k] == life {
		l.drop(k)
	}
}

// drop forgets an address. The caller holds mu.
func (l *learnedAddrs) drop(k learnedAddr) {
	life := l.m[k]
	if life == nil {
		return
	}
	if life.timer != nil {
		life.timer.Stop()
	}
	delete(l.m, k)
	l.tell(k.Iface)
}

// forgetIPv4 drops the IPv4 addresses of an interface whose DHCP client is gone: the kernel
// keeps the address until the lease ends, but nobody renews it, so it is not put back.
func (l *learnedAddrs) forgetIPv4(iface string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for k := range l.m {
		if k.Iface == iface && k.Addr.Addr().Is4() {
			l.drop(k)
		}
	}
}

func (l *learnedAddrs) tell(iface string) {
	var out []netip.Prefix
	for k := range l.m {
		if k.Iface == iface {
			out = append(out, k.Addr)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	l.notify(iface, out)
}

// restore puts the addresses back that an interface has lost, with what is left of their
// lifetimes. present lists the addresses an interface has.
func (l *learnedAddrs) restore(present func(iface string) []netip.Prefix) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	at, has := l.now(), map[string][]netip.Prefix{}
	left := func(t time.Time) uint32 { return uint32(max(t.Sub(at), 0) / time.Second) }
	for k, life := range l.m {
		if _, ok := has[k.Iface]; !ok {
			has[k.Iface] = present(k.Iface)
		}
		if slices.Contains(has[k.Iface], k.Addr) {
			continue
		}
		var valid, pref uint32
		if !life.valid.IsZero() {
			if valid, pref = left(life.valid), left(life.pref); valid == 0 {
				continue // about to end
			}
		}
		if err := l.set(k.Iface, k.Addr, valid, pref); err != nil {
			slog.Debug("put a learned address back", "if", k.Iface, "addr", k.Addr, "err", err) // the device may come later
			continue
		}
		slog.Info("learned address put back", "if", k.Iface, "addr", k.Addr)
	}
}
