package main

// The Linux side of HSRP: the loop of one group. Its socket, the virtual addresses and
// their announcements are shared with VRRP (fhrp_linux.go).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// cleanHSRP removes the classifiers a previous run left behind. The addresses go when
// each group starts.
func cleanHSRP() {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	var idx []int
	for _, i := range ifs {
		if !liveGatewayDevice(i.Name) { // the group about to start puts its own in its place
			idx = append(idx, i.Index)
		}
	}
	cleanVMAC(idx)
}

// hsrpFilter accepts HSRP, and what the group answers for the kernel: ARP requests or
// neighbour solicitations. Frames of a VLAN on top of the interface are not ours.
func hsrpFilter(v6 bool) []syscall.SockFilter {
	const vlanPresent = 0xfffff000 + 48 // SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT
	if v6 {
		return []syscall.SockFilter{
			{Code: 0x30, K: vlanPresent},
			{Code: 0x15, K: 0, Jf: 10},
			{Code: 0x28, K: 12},
			{Code: 0x15, K: 0x86dd, Jf: 8},
			{Code: 0x30, K: 20}, // next header
			{Code: 0x15, K: 17, Jf: 2},
			{Code: 0x28, K: 56}, // UDP destination port
			{Code: 0x15, K: hsrpPort6, Jt: 3, Jf: 4},
			{Code: 0x15, K: 58, Jf: 3},
			{Code: 0x30, K: 54}, // ICMPv6 type
			{Code: 0x15, K: 135, Jf: 1},
			{Code: 0x06, K: 512},
			{Code: 0x06, K: 0},
		}
	}
	return []syscall.SockFilter{
		{Code: 0x30, K: vlanPresent},
		{Code: 0x15, K: 0, Jf: 10},
		{Code: 0x28, K: 12},
		{Code: 0x15, K: 0x806, Jt: 7},
		{Code: 0x15, K: 0x800, Jf: 7},
		{Code: 0x30, K: 23}, // protocol
		{Code: 0x15, K: 17, Jf: 5},
		{Code: 0xb1, K: 14}, // X = IP header length
		{Code: 0x48, K: 16}, // UDP destination port
		{Code: 0x15, K: hsrpPort, Jf: 2},
		{Code: 0x05, K: 0},
		{Code: 0x06, K: 512},
		{Code: 0x06, K: 0},
	}
}

// hsrpServe runs one group until ctx ends or something fails.
func hsrpServe(ctx context.Context, r *hsrpRun) error {
	g := r.cfg.Load()
	dev, err := net.InterfaceByName(g.Interface)
	if err != nil {
		return err
	}
	v6, v2 := g.v6(), g.V2
	virt := g.virtual(v2)
	learn := !v6 && g.Address == ""
	find := virt
	if learn {
		find = nil // the address decides the subnet, and is not known yet
	}
	local, err := fhrpSource(dev, find, v6)
	if err != nil {
		return err
	}
	if err := fhrpLinkCheck(dev, g.VRF, local); err != nil {
		return err
	}
	was := !learn && takeLiveGateway("hsrp "+g.key()+g.Family) // held before a live upgrade: no election
	if was {
		r.faulted.Store(false)
	} else if err := r.hold(ctx); err != nil { // standby delay
		return err
	}
	watch := &fhrpWatch{look: func() fhrpFacts { return fhrpLook(dev, r.cfg.Load().VRF, local) }}
	if err := watch.begin(); err != nil {
		return err
	}
	etherType, multicast := uint16(0x800), net.HardwareAddr{1, 0, 0x5e, 0, 0, 2}
	switch {
	case v6:
		etherType, multicast = 0x86dd, net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0x66}
	case v2:
		multicast = net.HardwareAddr{1, 0, 0x5e, 0, 0, 0x66}
	}
	members := []net.HardwareAddr{multicast}
	if v6 { // solicitations for the link-local address, which the kernel does not have
		b := virt[0].As16()
		members = append(members, net.HardwareAddr{0x33, 0x33, 0xff, b[13], b[14], b[15]})
	}
	rx, err := fhrpSocket(dev, hsrpFilter(v6), members...)
	if err != nil {
		return err
	}
	defer syscall.Close(rx) // read only by this goroutine
	l := &fhrpLink{parent: dev, name: dev.Name, vrf: g.VRF, mac: dev.HardwareAddr, tx: rx, v6: v6, mainLocal6: g.MainLocal6,
		key: "hsrp " + g.key() + g.Family, live: was}
	setIPs := func(vip netip.Addr) {
		l.ips, l.answer = nil, nil
		if v6 {
			l.ips, l.answer = virt[1:], virt[:1]
			return
		}
		if vip.IsValid() {
			l.ips = append(l.ips, vip)
		}
		if learn {
			l.ips = append(l.ips, virt...)
		} else {
			l.ips = append(l.ips, virt[1:]...)
		}
	}
	if learn {
		setIPs(netip.Addr{})
	} else {
		setIPs(virt[0])
	}
	if !g.UseBIA {
		m := g.vmac(v2)
		l.mac = net.HardwareAddr(m[:])
		l.vmac = uint32(g.ID) + 1
	}
	defer l.quiet(false)
	if !was {
		if err := l.release(); err != nil { // a stale copy of our addresses
			return err
		}
	}
	defer func() {
		if err := l.release(); err != nil {
			slog.Error("HSRP cleanup", "interface", g.Interface, "group", g.ID, "err", err)
		}
	}()

	var bia [6]byte
	copy(bia[:], dev.HardwareAddr)
	var sent, rcvd, badAuth uint64
	var why string
	send := func(e *hsrpElection, o hsrpOut) error {
		now := time.Now()
		s, err := r.signer(now)
		if err != nil {
			why = err.Error() // not authenticated is worse than silent
			return nil
		}
		hello, hold := e.timers()
		m := hsrpMsg{v2: v2, op: o.op, state: o.state, group: g.ID, prio: e.prio, hello: hello, hold: hold, vip: e.vip, ident: bia, src: local}
		// the active router sends from the virtual MAC, so that switches know where it is
		src := dev.HardwareAddr
		if o.state == hsrpActive && l.held {
			src = l.mac
		}
		sent++
		err = l.sendFrom(src, multicast, etherType, hsrpPacket(local, v2, m.encode(s)))
		if errors.Is(err, syscall.ENOBUFS) {
			return nil
		}
		return err
	}
	e := &hsrpElection{local: local, learnVIP: learn, jitter: rand.Float64, syncing: r.m.syncing}
	if !learn {
		e.vip = virt[0]
	}
	settings := func(now time.Time) (shutBy int) {
		g = r.cfg.Load()
		e.preempt = g.Preempt
		e.delay = time.Duration(g.DelayMin) * time.Second
		if !r.served.Load() && g.DelayReload > 0 && time.Since(vrrpBoot) < 5*time.Minute {
			e.delay = time.Duration(g.DelayReload) * time.Second
		}
		e.syncMax = time.Duration(g.DelaySync) * time.Second
		e.hello, e.hold = time.Duration(g.HelloMS)*time.Millisecond, time.Duration(g.HoldMS)*time.Millisecond
		p, shutBy := r.priority()
		e.setPriority(now, p)
		return shutBy
	}
	settings(time.Now())
	e.state = hsrpInit
	secondary := g.Secondary
	buf := make([]byte, 2048)
	var split vrrpSplit
	defer func() { r.gave(&r.m.ha, r.cfg.Load().syncName()) }() // the deferred release takes the addresses
	check, repeat := time.Now().Add(time.Second), time.Time{}
	timeout := 20 * time.Millisecond
	for ctx.Err() == nil {
		n, from, err := portRecvfrom(rx, buf, l.parent.Name)
		now := time.Now()
		if err != nil && err != syscall.EAGAIN && err != syscall.EINTR {
			return err
		}
		why = ""
		shutBy := settings(now)
		if !slices.Equal(secondary, g.Secondary) { // the election goes on
			secondary, virt = g.Secondary, g.virtual(v2)
			old := l.ips
			setIPs(e.vip)
			if err := l.moved(old); err != nil {
				return err
			}
		}
		if h, _ := e.timers(); h < 200*time.Millisecond && timeout == 20*time.Millisecond {
			timeout = 4 * time.Millisecond // millisecond timers: wake up in time for them
			_ = syscall.SetsockoptTimeval(rx, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 4000})
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); err != nil || ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			n = 0
		}
		if n > 0 && !dot1xAdmitsFrame(l.parent.Name, buf[:n]) {
			n = 0 // the socket hears closed ports too: nobody there takes the group over
		}
		if n > 14 && l.held {
			hsrpAnswer(l, buf[:n])
		}
		if g.Follow != "" {
			// the state of the group it follows; no messages of its own
			st := hsrpInit
			o := r.leader()
			if o == nil {
				why = "follows " + g.Follow + ", which does not run here"
			} else if st = int(o.state.Load()); st != hsrpActive {
				why = "follows " + g.Follow
			}
			e.state = st
		} else {
			switch {
			case shutBy != 0:
				if e.state != hsrpInit {
					e.end()
				}
				why = fmt.Sprintf("tracked object %d is down", shutBy)
			case e.state == hsrpInit:
				e.begin(now)
				if was {
					e.toActive(now, false)
				}
				was = false
			}
			if n > 14 {
				if src, p, ok := hsrpPayload(buf[14:n], v2, v6); ok && src != local && (v6 || watch.onLink(src)) {
					if m, ok := decodeHSRP(p, v2); ok && m.group == g.ID && m.vip.Is6() == v6 {
						m.src = src
						if !r.authentic(now, &m, p) {
							badAuth++
							warnOnce(fmt.Sprintf("hsrp auth %s %d %s", g.Interface, g.ID, src), "HSRP: message with bad authentication ignored",
								"interface", g.Interface, "group", g.ID, "from", src)
						} else {
							rcvd++
							if e.vip.IsValid() && m.op == hsrpHello && m.vip != e.vip && !(learn && m.state == hsrpActive) {
								warnOnce(fmt.Sprintf("hsrp vip %s %d %s %s", g.Interface, g.ID, src, m.vip), "HSRP: another router has a different virtual address for the group",
									"interface", g.Interface, "group", g.ID, "from", src, "theirs", m.vip, "ours", e.vip)
							}
							if e.state == hsrpActive && m.op == hsrpHello && m.state == hsrpActive && !e.higher(&m) {
								split.foreign(now, 3*e.holdTime()/2, r, src)
							}
							e.receive(now, &m)
						}
					}
				}
			}
			e.tick(now)
		}
		split.tick(now, 3*e.holdTime()/2, r)
		if e.state == hsrpActive && !l.held {
			if !v6 {
				setIPs(e.vip)
			}
			r.took(&r.m.ha, g.syncName()) // conntrack sync commits before the addresses move
			err := l.claim()
			if err != nil && l.vmac != 0 && !l.held {
				// no eBPF or a device with one MAC address only: as with use-bia
				slog.Warn("HSRP: the interface cannot answer with the virtual MAC, using its own", "interface", g.Interface, "group", g.ID, "err", err)
				_ = l.release()
				l.quiet(false)
				l.vmac, l.mac = 0, dev.HardwareAddr
				err = l.claim()
			}
			if err != nil {
				return err
			}
			watch.took()
			repeat = now.Add(time.Second)
		} else if e.state != hsrpActive && l.held {
			if err := l.release(); err != nil {
				return err
			}
			r.gave(&r.m.ha, g.syncName())
		}
		for _, o := range e.take() {
			if err := send(e, o); err != nil {
				return err
			}
		}
		if l.held && !now.Before(repeat) {
			// twice more after a takeover; a follower sends no hellos, so it keeps the
			// switches' entry for its virtual MAC alive with these
			if l.garps > 0 || g.Follow != "" {
				_ = l.announce()
			}
			repeat = now.Add(time.Second)
			if l.garps <= 0 {
				repeat = now.Add(10 * time.Second)
			}
		}
		if e.state >= hsrpStandby || e.active.addr.IsValid() {
			r.served.Store(true)
		}
		if !now.Before(check) {
			check = now.Add(time.Second)
			if err := watch.check(); err != nil {
				return err
			}
			if vmac := l.vmac; l.held && vmac != 0 && watch.lost(func() bool { return vmacPresent(dev.Index, vmac) }) {
				return fmt.Errorf("%s: the classifier for the virtual MAC is gone", dev.Name)
			}
		}
		hello, holdT := e.timers()
		r.publish(e.state, why, func(s *HSRPStatus) {
			s.EffectivePriority, s.Local, s.MAC, s.VirtualMAC = e.prio, local.String(), l.mac.String(), l.vmac != 0
			s.HelloMS, s.HoldMS = int(hello/time.Millisecond), int(holdT/time.Millisecond)
			s.NextHelloMS = 0
			if e.state >= hsrpSpeak && g.Follow == "" {
				s.NextHelloMS = int(max(e.helloAt.Sub(now), 0) / time.Millisecond)
			}
			s.Active, s.Standby = nil, nil
			if g.Follow == "" {
				s.Active, s.Standby = hsrpPeerStatus(now, e.active, local), hsrpPeerStatus(now, e.standby, local)
			}
			s.Address, s.Learned = "", learn
			if e.vip.IsValid() {
				s.Address = e.vip.String()
			}
			s.Sent, s.Received, s.BadAuth = sent, rcvd, badAuth
			s.SplitBrain, s.SplitBrains = split.active, split.events
		})
	}
	if g.Follow == "" {
		e.end() // resign: the standby router takes over at once
		for _, o := range e.take() {
			_ = send(e, o)
		}
	}
	return nil
}

// hsrpAnswer replies to ARP requests and neighbour solicitations for the virtual
// addresses with the group's MAC. With the interface's own MAC the kernel answers for
// the addresses it has.
func hsrpAnswer(l *fhrpLink, frame []byte) {
	vips := l.answer
	if l.vmac != 0 {
		vips = append(append([]netip.Addr{}, l.answer...), l.ips...)
	}
	if l.v6 {
		if dst, p, ok := ndAnswer(frame, vips, l.mac); ok {
			_ = l.send(dst, 0x86dd, p)
		}
		return
	}
	if dst, p, ok := arpAnswer(frame, vips, l.mac); ok {
		_ = l.send(dst, 0x806, p)
	}
}
