package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"syscall"
	"time"
)

// The Linux side of VRRP: the loop of one group. Its socket, the virtual addresses
// and their announcements are shared with HSRP (fhrp_linux.go).

const vrrpAlias = "bgprouter:vrrp"

// cleanVRRP removes macvlan devices a previous run left behind. Ownership is
// read from the alias, never inferred from a name.
func cleanVRRP() error {
	out, err := execRunner("ip", "-j", "-d", "link", "show", "type", "macvlan")
	if err != nil {
		return err
	}
	links, err := parseIPLinks(out)
	if err != nil {
		return err
	}
	for name, l := range links {
		if l.Kind == "macvlan" && l.Alias == vrrpAlias && !liveGatewayDevice(name) {
			if err := vrrpIP("link", "del", "dev", name); err != nil {
				return err
			}
		}
	}
	return nil
}

// vrrpIP runs ip. Tests replace it.
var vrrpIP = func(args ...string) error {
	out, err := execRunner(append([]string{"ip"}, args...)...)
	if err != nil {
		return fmt.Errorf("ip %s: %w %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// vrrpServe runs one group until ctx ends or something fails.
func vrrpServe(ctx context.Context, r *vrrpRun) error {
	g := r.cfg.Load()
	dev, err := net.InterfaceByName(g.Interface)
	if err != nil {
		return err
	}
	local, err := fhrpSource(dev, g.virtual(), g.v6())
	if err != nil {
		return err
	}
	if err := fhrpLinkCheck(dev, r.vrf, local); err != nil {
		return err
	}
	was := takeLiveGateway("vrrp " + g.key()) // held before a live upgrade: no election
	if was {
		r.faulted.Store(false)
	} else if err := r.hold(ctx); err != nil { // vrrp delay minimum|reload (vrrp_ha.go)
		return err
	}
	watch := &fhrpWatch{look: func() fhrpFacts { return fhrpLook(dev, r.vrf, local) }}
	if err := watch.begin(); err != nil {
		return err
	}
	etherType, offset := uint32(0x800), uint32(23)
	multicast := net.HardwareAddr{1, 0, 0x5e, 0, 0, 0x12}
	if g.v6() {
		etherType, offset = 0x86dd, 20
		multicast = net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0x12}
	}
	rx, err := fhrpSocket(dev, []syscall.SockFilter{
		{Code: 0x28, K: 12}, // EtherType
		{Code: 0x15, K: etherType, Jf: 3},
		{Code: 0x30, K: offset}, // IP protocol / next header
		{Code: 0x15, K: 112, Jf: 1},
		{Code: 0x06, K: 256},
		{Code: 0x06, K: 0},
	}, multicast)
	if err != nil {
		return err
	}
	defer syscall.Close(rx) // read only by this goroutine
	vm := g.vmac()
	l := &fhrpLink{parent: dev, name: dev.Name, vrf: r.vrf, mac: dev.HardwareAddr, tx: rx, v6: g.v6(), mainLocal6: r.mainLocal6,
		key: "vrrp " + g.key(), live: was}
	for _, a := range g.virtual() {
		// Without the virtual MAC an IPv6 group installs only its global addresses: a
		// second link-local address on the interface would be taken for the router's own.
		if a.IsLinkLocalUnicast() && !g.VirtualMAC {
			continue
		}
		l.ips = append(l.ips, a)
	}
	if g.VirtualMAC {
		fam := 4
		if g.v6() {
			fam = 6
		}
		l.macvlan, l.name, l.mac = true, fmt.Sprintf("vr%d.%x.%d", fam, dev.Index, g.ID), net.HardwareAddr(vm[:])
		if len(l.name) > 15 {
			return fmt.Errorf("interface index too large for a macvlan name")
		}
	}
	defer l.quiet(false)
	// a stale copy of our addresses (a crash, a takeover we missed) goes first
	if !was {
		if err := l.release(); err != nil {
			return err
		}
	}
	defer func() {
		if err := l.release(); err != nil {
			slog.Error("VRRP cleanup", "interface", g.Interface, "group", g.ID, "err", err)
		}
	}()
	advertise := func(prio int) error {
		g := r.cfg.Load()
		switch {
		case g.v6():
			return l.send(multicast, 0x86dd, advert6(local, g.ID, prio, g.advertInterval(), g.virtual()))
		case r.v2:
			return l.send(multicast, 0x800, advert4v2(local, g.ID, prio, g.advertInterval(), g.virtual()))
		}
		return l.send(multicast, 0x800, advert4(local, g.ID, prio, g.advertInterval(), g.virtual()))
	}
	prio, inhibit, why := r.syncView()
	e := &vrrpElection{local: local, prio: prio, preempt: !g.NoPreempt, delay: time.Duration(g.PreemptDelay) * time.Second,
		interval: g.advertInterval(), inhibit: inhibit, v2: r.v2}
	now := time.Now()
	started := now
	e.begin(now)
	if was {
		e.downAt = now // master at once, if nothing inhibits it
	}
	r.publish(func(s *VRRPStatus) {
		s.State, s.Reason, s.Local, s.MAC, s.EffectivePriority, s.MasterAddr = "Backup", why, local.String(), l.mac.String(), prio, ""
	})
	check := now.Add(time.Second)
	buf := make([]byte, 2048)
	var split vrrpSplit
	defer r.resigned() // the deferred release takes the addresses
	var sent, rcvd uint64
	for ctx.Err() == nil {
		n, from, err := portRecvfrom(rx, buf, l.parent.Name)
		now = time.Now()
		if err != nil && err != syscall.EAGAIN && err != syscall.EINTR {
			return err
		}
		// settings that changed in place, the trackers and the sync group
		g = r.cfg.Load()
		e.preempt, e.delay, e.interval = !g.NoPreempt, time.Duration(g.PreemptDelay)*time.Second, g.advertInterval()
		prio, inhibit, why = r.syncView()
		e.setPriority(now, prio)
		e.inhibit = inhibit
		if inhibit && e.master {
			// a member of the sync group failed: hand this group over too
			_ = advertise(0)
			sent++
			e.begin(now)
			if err := l.release(); err != nil {
				return err
			}
			r.resigned()
		}
		if err == nil && n > 14 {
			if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
				n = 0 // our own
			}
			if n > 0 && !dot1xAdmitsFrame(l.parent.Name, buf[:n]) {
				n = 0 // the socket hears closed ports too: nobody there takes the addresses over
			}
		}
		if err == nil && n > 14 {
			var a vrrpAdvert
			var ok bool
			if g.v6() {
				a, ok = decodeVRRP6(buf[14:n], g.ID)
			} else if r.v2 {
				if a, ok = decodeVRRP4v2(buf[14:n], g.ID); ok && a.interval != e.interval {
					warnOnce(fmt.Sprintf("vrrp2 %s %d %s %s", g.Interface, g.ID, a.source, a.interval), "VRRPv2: advertisements with another interval than the group's are ignored (RFC 3768)",
						"interface", g.Interface, "group", g.ID, "from", a.source, "interval", a.interval, "own", e.interval)
					ok = false
				}
			} else {
				a, ok = decodeVRRP4(buf[14:n], g.ID)
			}
			if ok && a.source != local && (g.v6() || watch.onLink(a.source)) {
				rcvd++
				wasMaster := e.master
				if e.receive(now, a) {
					if err := l.release(); err != nil {
						return err
					}
					r.resigned()
				} else if wasMaster && a.priority > 0 {
					split.foreign(now, 3*e.interval, r, a.source) // vrrp_ha.go
				}
			}
		}
		split.tick(now, 3*e.interval, r)
		became, send := e.tick(now)
		if became {
			r.becoming() // conntrack sync commits before the addresses move (vrrp_ha.go)
			if err := l.claim(); err != nil {
				return err
			}
			watch.took()
		}
		if was && (e.master || !inhibit || now.Sub(started) > 3*time.Second) {
			if was = false; !e.master { // somebody better is there, or the sync group is down
				l.adopt()
				if err := l.release(); err != nil {
					return err
				}
			}
		}
		if send {
			if err := advertise(e.prio); err != nil {
				return err
			}
			sent++
			if e.master && l.garps > 0 && !became {
				_ = l.announce()
			}
		}
		if !now.Before(check) {
			check = now.Add(time.Second)
			if err := watch.check(); err != nil {
				return err
			}
			if index, name := l.index, l.name; e.master && g.VirtualMAC && watch.lost(func() bool {
				cur, err := net.InterfaceByIndex(index)
				return err == nil && cur.Name == name
			}) {
				return fmt.Errorf("%s vanished", l.name)
			}
		}
		state, master := "Backup", ""
		if e.master {
			state, master = "Master", local.String()
		} else if e.masterAddr.IsValid() {
			master = e.masterAddr.String()
		}
		mi := int(e.masterInt / time.Millisecond)
		r.publish(func(s *VRRPStatus) {
			s.State, s.MasterAddr, s.MasterAdvertMS, s.EffectivePriority = state, master, mi, e.prio
			s.Reason = why
			s.AdvertsSent, s.AdvertsReceived = sent, rcvd
			s.SplitBrain, s.SplitBrains = split.active, split.events
		})
	}
	if e.master {
		_ = advertise(0) // resign: the backup takes over after its skew time
	}
	return nil
}
