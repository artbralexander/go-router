package main

// The Linux side that VRRP and HSRP share: an AF_PACKET socket per group that
// receives the protocol's packets (before a macvlan could take them) and sends
// them, gratuitous ARP and unsolicited neighbour advertisements; and the virtual
// addresses. They go on the interface itself, in one of three ways:
//
//   - with the interface's MAC (VRRP's default, HSRP's "standby use-bia");
//   - on a macvlan device with the virtual MAC (VRRP's "virtual-mac", alias
//     bgprouter:vrrp);
//   - on the interface with the virtual MAC (HSRP): a tc classifier makes the kernel
//     take frames for the virtual MAC as its own (fhrp_vmac.go), so that everything
//     configured on the interface applies to them.

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
)

// fhrpLink holds what a group owns while it runs.
type fhrpLink struct {
	parent *net.Interface
	name   string // the device holding the addresses: the parent or the macvlan
	vrf    string
	mac    net.HardwareAddr // the MAC the addresses answer with
	index  int              // the macvlan's index, 0 while it does not exist
	tx     int
	v6     bool
	ips    []netip.Addr // installed on takeover
	answer []netip.Addr // answered and announced, but not installed (HSRP's link-local address)
	held   bool         // the addresses are installed
	garps  int          // gratuitous ARPs / unsolicited NAs still to repeat

	macvlan    bool
	mainLocal6 bool   // overlapsVRF6
	vmac       uint32 // tc filter handle: the parent takes frames for mac too (fhrp_vmac.go)
	taken      bool   // the vmac filter is attached
	quieted    bool

	key  string // in live_hold.go
	live bool   // the addresses were held before a live upgrade
}

// fhrpSocket opens a packet socket on dev with a filter and multicast memberships.
func fhrpSocket(dev *net.Interface, filter []syscall.SockFilter, multicast ...net.HardwareAddr) (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	err = syscall.AttachLsf(fd, filter)
	if err == nil {
		err = syscall.Bind(fd, &syscall.SockaddrLinklayer{Ifindex: dev.Index, Protocol: htons(syscall.ETH_P_ALL)})
	}
	for _, m := range multicast {
		if err == nil {
			err = packetMember(fd, dev.Index, syscall.PACKET_ADD_MEMBERSHIP, syscall.PACKET_MR_MULTICAST, m)
		}
	}
	if err == nil {
		err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 20000})
	}
	if err != nil {
		syscall.Close(fd)
		return -1, err
	}
	_ = wantMark(fd) // for portRecvfrom
	return fd, nil
}

const packetMRUnicast = 3 // PACKET_MR_UNICAST, which package syscall lacks

// packetMember adds or drops a MAC address of the device's receive filter.
func packetMember(fd, ifindex, op, kind int, mac net.HardwareAddr) error {
	var mr [16]byte
	binary.NativeEndian.PutUint32(mr[:], uint32(ifindex))
	binary.NativeEndian.PutUint16(mr[4:], uint16(kind))
	binary.NativeEndian.PutUint16(mr[6:], 6)
	copy(mr[8:], mac)
	return syscall.SetsockoptString(fd, syscall.SOL_PACKET, op, string(mr[:]))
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

// quiet keeps the interface from answering ARP for, or asking with, an address of
// another MAC while a group with a virtual MAC runs.
func (l *fhrpLink) quiet(on bool) {
	if on == l.quieted {
		return
	}
	l.quieted = on
	if !on {
		fhrpSysctls.release(l.parent.Name)
		return
	}
	if err := fhrpSysctls.acquire(l.parent.Name); err != nil && !l.v6 {
		slog.Warn("the interface may use its own MAC in ARP for the virtual address", "err", err)
	}
}

// release removes the addresses (and the macvlan).
func (l *fhrpLink) release() error {
	liveDropGateway(l.key)
	fhrpNoteMAC(l.parent.Name, l.mac, l.v6, nil, false)
	if l.macvlan {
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
	for _, a := range l.ips {
		if err := l.removeAddr(a); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if l.taken {
		_ = packetMember(l.tx, l.parent.Index, syscall.PACKET_DROP_MEMBERSHIP, packetMRUnicast, l.mac)
		l.taken = false
	}
	if l.vmac != 0 {
		vmacDetach(l.parent.Index, l.vmac) // also what a run that crashed left
	}
	l.held = false
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// adopt finds the macvlan that the process before a live upgrade made.
func (l *fhrpLink) adopt() bool {
	dev, err := net.InterfaceByName(l.name)
	if !l.live || err != nil || dev.HardwareAddr.String() != l.mac.String() || ifaceMaster(l.name) != l.vrf ||
		readTrimmed("/sys/class/net/"+l.name+"/ifalias") != vrrpAlias {
		return false
	}
	l.index = dev.Index
	return true
}

func (l *fhrpLink) removeAddr(a netip.Addr) error {
	if addrPresent(l.name, a) {
		if err := vrrpIP("addr", "del", prefixOf(a), "dev", l.name); err != nil {
			return err
		}
	}
	if l.mainLocal6 && a.Is6() && !a.IsLinkLocalUnicast() {
		_ = vrrpIP("-6", "route", "del", "local", prefixOf(a), "dev", l.name, "table", "main", "metric", "1")
	}
	return nil
}

// moved brings the addresses in line after l.ips changed from old, without giving up
// those that stay.
func (l *fhrpLink) moved(old []netip.Addr) error {
	if !l.held {
		return nil
	}
	for _, a := range old {
		if !slices.Contains(l.ips, a) {
			if err := l.removeAddr(a); err != nil {
				return err
			}
		}
	}
	return l.claim()
}

// claim installs the addresses and announces them.
func (l *fhrpLink) claim() error {
	if l.macvlan && l.adopt() {
		l.quiet(true)
	} else if l.macvlan {
		l.quiet(true)
		if err := vrrpIP("link", "add", "link", l.parent.Name, "name", l.name, "address", l.mac.String(), "type", "macvlan", "mode", "private"); err != nil {
			return err
		}
		args := []string{"link", "set", "dev", l.name, "alias", vrrpAlias, "addrgenmode", "none"}
		if l.vrf != "" {
			args = append(args, "master", l.vrf)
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
		if ifaceMaster(l.name) != l.vrf {
			return fmt.Errorf("%s: VRF mismatch", l.name)
		}
		if err := vrrpIP("link", "set", l.name, "up"); err != nil {
			return err
		}
	}
	if l.vmac != 0 {
		l.quiet(true)
		if err := vmacAttach(l.parent.Index, l.vmac, l.mac, slices.Concat(l.ips, l.answer)); err != nil {
			return err
		}
		if !l.taken { // not when the addresses change while we hold them
			l.taken = true
			if err := packetMember(l.tx, l.parent.Index, syscall.PACKET_ADD_MEMBERSHIP, packetMRUnicast, l.mac); err != nil {
				return fmt.Errorf("%s does not take a second MAC address: %w", l.parent.Name, err)
			}
		}
	}
	for _, a := range l.ips {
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
		if l.mainLocal6 && a.Is6() && !a.IsLinkLocalUnicast() {
			if err := vrrpIP("-6", "route", "replace", "local", prefixOf(a), "dev", l.name, "table", "main", "metric", "1"); err != nil {
				return err
			}
			_ = vrrpIP("-6", "route", "del", "local", prefixOf(a), "dev", l.name, "table", "local")
		}
	}
	l.held = true
	kept := liveGateway{Key: l.key, Dev: l.name, FD: -1}
	if l.taken {
		kept.FD = l.tx
	}
	liveHoldGateway(kept)
	fhrpNoteMAC(l.parent.Name, l.mac, l.v6, slices.Concat(l.ips, l.answer), true)
	l.garps = 3
	return l.announce()
}

// announce sends gratuitous ARP or unsolicited neighbour advertisements.
func (l *fhrpLink) announce() error {
	for _, a := range slices.Concat(l.ips, l.answer) {
		var err error
		if l.v6 {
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
func (l *fhrpLink) send(dst net.HardwareAddr, proto uint16, payload []byte) error {
	return l.sendFrom(l.mac, dst, proto, payload)
}

func (l *fhrpLink) sendFrom(src, dst net.HardwareAddr, proto uint16, payload []byte) error {
	addr := &syscall.SockaddrLinklayer{Ifindex: l.parent.Index, Halen: 6, Protocol: htons(proto)}
	copy(addr.Addr[:], dst)
	frame := make([]byte, 14+len(payload))
	copy(frame, dst)
	copy(frame[6:], src)
	binary.BigEndian.PutUint16(frame[12:], proto)
	copy(frame[14:], payload)
	return syscall.Sendto(l.tx, frame, 0, addr)
}

// fhrpLinkCheck verifies the parent: same device, up, in the VRF, with the source address.
func fhrpLinkCheck(dev *net.Interface, vrf string, local netip.Addr) error {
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

// fhrpLook answers the questions of fhrpWatch. Tests replace it.
var fhrpLook = func(dev *net.Interface, vrf string, local netip.Addr) fhrpFacts {
	return fhrpFacts{fhrpLinkCheck(dev, vrf, local), subnets4(dev)}
}

// fhrpSource is the address a group's packets come from: the interface's IPv4
// address in the subnet of the first virtual address (without one yet: the first
// address), or its first link-local address that is not a virtual one.
func fhrpSource(dev *net.Interface, virt []netip.Addr, v6 bool) (netip.Addr, error) {
	as, err := dev.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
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
		if v6 {
			if a.IsLinkLocalUnicast() {
				best = a // the oldest (the interface's own) comes last
			}
			continue
		}
		if a.Is4() && p.Bits() < 32 && (len(virt) == 0 || p.Contains(virt[0])) && !best.IsValid() {
			best = a
		}
	}
	if !best.IsValid() {
		switch {
		case v6:
			return best, fmt.Errorf("%s: waiting for an IPv6 link-local address", dev.Name)
		case len(virt) == 0:
			return best, fmt.Errorf("%s: no IPv4 address", dev.Name)
		}
		return best, fmt.Errorf("%s: no IPv4 address in the subnet of %s", dev.Name, virt[0])
	}
	return best, nil
}

// subnets4 are the interface's IPv4 subnets.
func subnets4(dev *net.Interface) (out []netip.Prefix) {
	as, _ := dev.Addrs()
	for _, x := range as {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Is4() && p.Bits() < 32 {
			out = append(out, p)
		}
	}
	return out
}
