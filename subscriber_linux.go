package main

// Subscriber sessions in the kernel: the programs through tcprog_linux.go, the nftables
// table of the access lists, a class with a queue per session, and the packet that makes a
// host learn the router's addresses at once.

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

type subLinux struct {
	tcBackend
	out *sockFD
}

func openSubKernel() (subKernel, error) {
	b, err := openTCBackend()
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		b.Close()
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	s, err := newSockFD(fd)
	if err != nil {
		b.Close()
		return nil, err
	}
	return &subLinux{b, s}, nil
}

func (k *subLinux) Close() {
	_ = k.out.Close()
	k.tcBackend.Close()
}

func (k *subLinux) Now() uint64  { return uint64(monotonicNS()) }
func (k *subLinux) Boot() string { return (&dot1xKernel{}).Boot() }

func (k *subLinux) addrs(port string) (out []netip.Prefix) {
	ifc, err := net.InterfaceByName(port)
	if err != nil {
		return nil
	}
	as, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
		}
	}
	return out
}

func (k *subLinux) Nets(port string) (out []netip.Prefix) {
	for _, p := range k.addrs(port) {
		if !p.Addr().IsLinkLocalUnicast() {
			out = append(out, p.Masked())
		}
	}
	return out
}

func (k *subLinux) Raise(port string) error { return errDisabled.raise(port) }
func (k *subLinux) Lower(port string) error { return setLinkState(port, false) }

// Greet sends what makes a host's neighbour table have the router: a question for the
// host's own address, from each address of the router in the same network.
func (k *subLinux) Greet(port string, mac [6]byte, host netip.Addr) {
	ifc, err := net.InterfaceByName(port)
	if err != nil || len(ifc.HardwareAddr) != 6 {
		return
	}
	own := [6]byte(ifc.HardwareAddr)
	for _, p := range k.addrs(port) {
		a := p.Addr()
		if a.Is4() != host.Is4() || !p.Contains(host) && !a.IsLinkLocalUnicast() {
			continue
		}
		f := subGreeting(mac, own, a, host)
		to := &syscall.SockaddrLinklayer{Protocol: htons(uint16(f[12])<<8 | uint16(f[13])), Ifindex: ifc.Index, Halen: 6}
		copy(to.Addr[:], mac[:])
		if err := k.out.write(func(fd int) error { return syscall.Sendto(fd, f, syscall.MSG_DONTWAIT, to) }); err != nil {
			slog.Debug("subscribers: greeting", "interface", port, "err", err)
		}
	}
}

func (k *subLinux) LoadACLs(script string) error {
	if script == "" {
		return subRemoveACLs()
	}
	return applyFirewall(script)
}

func (k *subLinux) HasACLs() bool {
	return exec.Command("nft", "-t", "list", "table", "netdev", subTable).Run() == nil
}

func subRemoveACLs() error {
	out, err := exec.Command("nft", "delete", "table", "netdev", subTable).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such file") {
		return fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (k *subLinux) Queues(dev string, set map[uint32]uint64, del []uint32, reset bool) error {
	return subQueueTC(dev, set, del, reset)
}

func (k *subLinux) NoQueues(dev string) {
	defer sessQoSDevs.Delete(dev)
	if ours, err := qosOurRoots(dev); err == nil && ours[dev] {
		if err := qosDelRoot(dev); err != nil {
			slog.Warn("subscribers: removing the queues", "interface", dev, "err", err)
		}
	}
}

// subCleanupStale opens the interfaces that an earlier run closed, for a router without
// subscribers. The programs themselves go with tcCleanupStale.
func subCleanupStale() {
	if _, err := os.Stat(subStateFile); errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := subRemoveACLs(); err != nil {
		slog.Warn("subscribers: cleanup", "err", err)
	}
	_ = os.Remove(subStateFile)
}
