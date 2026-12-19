package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// The Linux side of VRRP: an AF_PACKET socket per group that receives the
// advertisements (before a macvlan could take them) and sends advertisements,
// gratuitous ARP and unsolicited neighbour advertisements; the virtual
// addresses go on the interface itself, or with "virtual-mac" on a macvlan
// device with the virtual MAC (alias bgprouter:vrrp).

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
		if l.Kind == "macvlan" && l.Alias == vrrpAlias {
			if err := vrrpIP("link", "del", "dev", name); err != nil {
				return err
			}
		}
	}
	return nil
}

func vrrpIP(args ...string) error {
	out, err := execRunner(append([]string{"ip"}, args...)...)
	if err != nil {
		return fmt.Errorf("ip %s: %w %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// vrrpLink holds what a group owns while it runs.
type vrrpLink struct {
	g      *vrrpRun
	parent *net.Interface
	name   string // the device holding the addresses: the parent or the macvlan
	mac    net.HardwareAddr
	index  int // the macvlan's index, 0 while it does not exist
	tx     int
	held   bool // the addresses are installed
	garps  int  // gratuitous ARPs / unsolicited NAs still to repeat
}

// addrs are the addresses installed on takeover. Without the virtual MAC an
// IPv6 group installs only its global addresses: a second link-local address
// on the interface would be taken for the router's own.
func (l *vrrpLink) addrs() []netip.Addr {
	g := l.g.cfg.Load()
	var out []netip.Addr
	for _, a := range g.virtual() {
		if g.v6() && a.IsLinkLocalUnicast() && !g.VirtualMAC {
			continue
		}
		out = append(out, a)
	}
	return out
}

func prefixOf(a netip.Addr) string {
	if a.Is4() {
		return a.String() + "/32"
	}
	return a.String() + "/128"
}

// addrPresent tells whether dev has address a.
func addrPresent(dev string, a netip.Addr) bool {
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return false
	}
	as, _ := ifc.Addrs()
	for _, x := range as {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() == a {
			return true
		}
	}
	return false
}

// release removes the addresses (and the macvlan).
func (l *vrrpLink) release() error {
	g := l.g.cfg.Load()
	if g.VirtualMAC {
		if l.index == 0 {
			return nil
		}
		dev, err := net.InterfaceByIndex(l.index)
		if err != nil || dev.Name != l.name {
			l.index = 0
			return nil
		}
		alias, err := os.ReadFile("/sys/class/net/" + l.name + "/ifalias")
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(alias)) != vrrpAlias {
			return fmt.Errorf("%s ownership changed", l.name)
		}
		if err := vrrpIP("link", "del", "dev", l.name); err != nil {
			return err
		}
		l.index, l.held = 0, false
		return nil
	}
	var errs []string
	for _, a := range l.addrs() {
		if addrPresent(l.name, a) {
			if err := vrrpIP("addr", "del", prefixOf(a), "dev", l.name); err != nil {
				errs = append(errs, err.Error())
			}
		}
		if l.g.mainLocal6 && a.Is6() && !a.IsLinkLocalUnicast() {
			_ = vrrpIP("-6", "route", "del", "local", prefixOf(a), "dev", l.name, "table", "main", "metric", "1")
		}
	}
	l.held = false
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// claim installs the addresses and announces them.
func (l *vrrpLink) claim() error {
	g := l.g.cfg.Load()
	if g.VirtualMAC {
		if err := l.g.m.sysctl.acquire(l.parent.Name); err != nil && !g.v6() {
			slog.Warn("VRRP: the interface may answer ARP for the virtual address with its own MAC", "err", err)
		}
		if err := vrrpIP("link", "add", "link", l.parent.Name, "name", l.name, "address", l.mac.String(), "type", "macvlan", "mode", "private"); err != nil {
			return err
		}
		args := []string{"link", "set", "dev", l.name, "alias", vrrpAlias, "addrgenmode", "none"}
		if l.g.vrf != "" {
			args = append(args, "master", l.g.vrf)
		}
		if err := vrrpIP(args...); err != nil {
			_ = vrrpIP("link", "del", "dev", l.name)
			return err
		}
		dev, err := net.InterfaceByName(l.name)
		if err != nil {
			return err
		}
		l.index = dev.Index
		if ifaceMaster(l.name) != l.g.vrf {
			return fmt.Errorf("%s: VRF mismatch", l.name)
		}
		if err := vrrpIP("link", "set", l.name, "up"); err != nil {
			return err
		}
	}
	for _, a := range l.addrs() {
		args := []string{"addr", "add", prefixOf(a), "dev", l.name}
		if a.Is6() {
			args = append([]string{"-6"}, append(args, "nodad")...)
		}
		if !addrPresent(l.name, a) {
			if err := vrrpIP(args...); err != nil {
				return err
			}
		}
		// Linux looks at table local before the l3mdev rule: a global address that
		// overlaps a VRF's prefix would take that VRF's traffic. Move our local
		// route behind the VRF lookup.
		if l.g.mainLocal6 && a.Is6() && !a.IsLinkLocalUnicast() {
			if err := vrrpIP("-6", "route", "replace", "local", prefixOf(a), "dev", l.name, "table", "main", "metric", "1"); err != nil {
				return err
			}
			_ = vrrpIP("-6", "route", "del", "local", prefixOf(a), "dev", l.name, "table", "local")
		}
	}
	l.held = true
	l.garps = 3
	return l.announceAddrs()
}

// announceAddrs sends gratuitous ARP or unsolicited neighbour advertisements.
func (l *vrrpLink) announceAddrs() error {
	g := l.g.cfg.Load()
	for _, a := range l.addrs() {
		var err error
		if g.v6() {
			err = l.send(net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, 0x86dd, vrrp6Neighbor(a, l.mac))
		} else {
			err = l.send(net.HardwareAddr{255, 255, 255, 255, 255, 255}, 0x806, garp(a, l.mac))
		}
		if err != nil {
			return err
		}
	}
	l.garps--
	return nil
}

// send writes an Ethernet frame from the group's MAC on the parent.
func (l *vrrpLink) send(dst net.HardwareAddr, proto uint16, payload []byte) error {
	addr := &syscall.SockaddrLinklayer{Ifindex: l.parent.Index, Halen: 6, Protocol: htons(proto)}
	copy(addr.Addr[:], dst)
	frame := make([]byte, 14+len(payload))
	copy(frame, dst)
	copy(frame[6:], l.mac)
	binary.BigEndian.PutUint16(frame[12:], proto)
	copy(frame[14:], payload)
	return syscall.Sendto(l.tx, frame, 0, addr)
}

func (l *vrrpLink) advertise(local netip.Addr, prio int) error {
	g := l.g.cfg.Load()
	if g.v6() {
		return l.send(net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0x12}, 0x86dd, advert6(local, g.ID, prio, g.advertInterval(), g.virtual()))
	}
	return l.send(net.HardwareAddr{1, 0, 0x5e, 0, 0, 0x12}, 0x800, advert4(local, g.ID, prio, g.advertInterval(), g.virtual()))
}

// vrrpLinkCheck verifies the parent: same device, up, in the VRF, with the source address.
func vrrpLinkCheck(dev *net.Interface, vrf string, local netip.Addr) error {
	if ifaceMaster(dev.Name) != vrf {
		return fmt.Errorf("%s is not in vrf %q", dev.Name, vrf)
	}
	cur, err := net.InterfaceByIndex(dev.Index)
	if err != nil {
		return err
	}
	if cur.Name != dev.Name || len(cur.HardwareAddr) != 6 {
		return fmt.Errorf("%s unavailable or not Ethernet", dev.Name)
	}
	if cur.Flags&net.FlagRunning == 0 {
		return fmt.Errorf("%s is down", dev.Name)
	}
	if !addrPresent(dev.Name, local) {
		return fmt.Errorf("%s lost its address %s", dev.Name, local)
	}
	return nil
}

// vrrpSource is the address advertisements come from: the interface's IPv4
// address in the group's subnet, or its first link-local address that is not
// a virtual one.
func vrrpSource(dev *net.Interface, g *VRRPGroup) (netip.Addr, error) {
	as, err := dev.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	virt := g.virtual()
	var best netip.Addr
	for _, x := range as {
		p, err := netip.ParsePrefix(x.String())
		if err != nil {
			continue
		}
		a := p.Addr()
		if slices.Contains(virt, a) {
			continue
		}
		if g.v6() {
			if a.IsLinkLocalUnicast() {
				best = a // the oldest (the interface's own) comes last
			}
			continue
		}
		if a.Is4() && p.Bits() < 32 && p.Contains(virt[0]) && !best.IsValid() {
			best = a
		}
	}
	if !best.IsValid() {
		if g.v6() {
			return best, fmt.Errorf("%s: waiting for an IPv6 link-local address", dev.Name)
		}
		return best, fmt.Errorf("%s: no IPv4 address in the subnet of %s", dev.Name, virt[0])
	}
	return best, nil
}

// vrrpServe runs one group until ctx ends or something fails.
func vrrpServe(ctx context.Context, r *vrrpRun) error {
	g := r.cfg.Load()
	dev, err := net.InterfaceByName(g.Interface)
	if err != nil {
		return err
	}
	local, err := vrrpSource(dev, g)
	if err != nil {
		return err
	}
	if err := vrrpLinkCheck(dev, r.vrf, local); err != nil {
		return err
	}
	if err := r.hold(ctx); err != nil { // vrrp delay minimum|reload (vrrp_ha.go)
		return err
	}
	if err := vrrpLinkCheck(dev, r.vrf, local); err != nil {
		return err
	}
	etherType, offset := uint32(0x800), uint32(23)
	multicast := net.HardwareAddr{1, 0, 0x5e, 0, 0, 0x12}
	if g.v6() {
		etherType, offset = 0x86dd, 20
		multicast = net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0x12}
	}
	rx, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(rx) // read only by this goroutine
	if err := syscall.AttachLsf(rx, []syscall.SockFilter{
		{Code: 0x28, K: 12}, // EtherType
		{Code: 0x15, K: etherType, Jf: 3},
		{Code: 0x30, K: offset}, // IP protocol / next header
		{Code: 0x15, K: 112, Jf: 1},
		{Code: 0x06, K: 256},
		{Code: 0x06, K: 0},
	}); err != nil {
		return err
	}
	if err := syscall.Bind(rx, &syscall.SockaddrLinklayer{Ifindex: dev.Index, Protocol: htons(syscall.ETH_P_ALL)}); err != nil {
		return err
	}
	var mr [16]byte
	binary.NativeEndian.PutUint32(mr[:], uint32(dev.Index))
	binary.NativeEndian.PutUint16(mr[6:], 6)
	copy(mr[8:], multicast)
	if err := syscall.SetsockoptString(rx, syscall.SOL_PACKET, syscall.PACKET_ADD_MEMBERSHIP, string(mr[:])); err != nil {
		return err
	}
	if err := syscall.SetsockoptTimeval(rx, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 20000}); err != nil {
		return err
	}
	vm := g.vmac()
	l := &vrrpLink{g: r, parent: dev, name: dev.Name, mac: dev.HardwareAddr, tx: rx}
	if g.VirtualMAC {
		fam := 4
		if g.v6() {
			fam = 6
		}
		l.name, l.mac = fmt.Sprintf("vr%d.%x.%d", fam, dev.Index, g.ID), net.HardwareAddr(vm[:])
		if len(l.name) > 15 {
			return fmt.Errorf("interface index too large for a macvlan name")
		}
		defer r.m.sysctl.release(dev.Name)
	}
	// a stale copy of our addresses (a crash, a takeover we missed) goes first
	if err := l.release(); err != nil {
		return err
	}
	defer func() {
		if err := l.release(); err != nil {
			slog.Error("VRRP cleanup", "interface", g.Interface, "group", g.ID, "err", err)
		}
	}()
	prio, inhibit, why := r.syncView()
	e := &vrrpElection{local: local, prio: prio, preempt: !g.NoPreempt, delay: time.Duration(g.PreemptDelay) * time.Second,
		interval: g.advertInterval(), inhibit: inhibit}
	now := time.Now()
	e.begin(now)
	r.publish(func(s *VRRPStatus) {
		s.State, s.Reason, s.Local, s.MAC, s.EffectivePriority, s.MasterAddr = "Backup", why, local.String(), l.mac.String(), prio, ""
	})
	check := now.Add(time.Second)
	buf := make([]byte, 2048)
	var split vrrpSplit
	defer r.resigned() // the deferred release takes the addresses
	var sent, rcvd uint64
	for ctx.Err() == nil {
		n, from, err := syscall.Recvfrom(rx, buf, 0)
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
			_ = l.advertise(local, 0)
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
		}
		if err == nil && n > 14 {
			var a vrrpAdvert
			var ok bool
			if g.v6() {
				a, ok = decodeVRRP6(buf[14:n], g.ID)
			} else {
				a, ok = decodeVRRP4(buf[14:n], g.ID)
			}
			if ok && a.source != local && (g.v6() || primary4OK(dev, a.source)) {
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
		}
		if send {
			if err := l.advertise(local, e.prio); err != nil {
				return err
			}
			sent++
			if e.master && l.garps > 0 && !became {
				_ = l.announceAddrs()
			}
		}
		if !now.Before(check) {
			check = now.Add(time.Second)
			if err := vrrpLinkCheck(dev, r.vrf, local); err != nil {
				return err
			}
			if e.master && g.VirtualMAC {
				cur, err := net.InterfaceByIndex(l.index)
				if err != nil || cur.Name != l.name {
					return fmt.Errorf("%s vanished", l.name)
				}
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
		_ = l.advertise(local, 0) // resign: the backup takes over after its skew time
	}
	return nil
}

// primary4OK accepts IPv4 advertisements from the interface's subnets only.
func primary4OK(dev *net.Interface, src netip.Addr) bool {
	as, _ := dev.Addrs()
	for _, x := range as {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Is4() && p.Bits() < 32 && p.Contains(src) {
			return true
		}
	}
	return false
}
