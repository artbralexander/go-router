package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
)

// kernelAccess is the kernel's side of the tunnels that follow their uplink (v6access.go).
type kernelAccess struct{}

func (kernelAccess) uplink(name string) (accessUplink, bool) {
	ifc, err := net.InterfaceByName(name)
	if a, perr := netip.ParseAddr(name); err != nil && perr == nil {
		if ifc = ifaceWithAddr(a); ifc != nil {
			name, err = ifc.Name, nil
		}
	}
	if err != nil {
		return accessUplink{}, false
	}
	var v4 []netip.Addr
	if as, err := ifc.Addrs(); err == nil {
		for _, x := range as {
			if n, ok := x.(*net.IPNet); ok && n.IP.To4() != nil {
				a, _ := netip.AddrFromSlice(n.IP.To4())
				v4 = append(v4, a)
			}
		}
	}
	b, _ := os.ReadFile("/proc/net/if_inet6")
	return accessUplink{Name: name, Index: ifc.Index, MTU: ifc.MTU, MAC: ifc.HardwareAddr,
		Up: ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0, Addrs: upstreamAddrs(string(b), name), Addrs4: v4}, true
}

// ifaceWithAddr is the interface that has an address, for "tunnel source ADDRESS".
func ifaceWithAddr(a netip.Addr) *net.Interface {
	ifs, _ := net.Interfaces()
	for i := range ifs {
		as, _ := ifs[i].Addrs()
		for _, x := range as {
			if n, ok := x.(*net.IPNet); ok {
				if b, ok := netip.AddrFromSlice(n.IP); ok && b.Unmap() == a {
					return &ifs[i]
				}
			}
		}
	}
	return nil
}

func (kernelAccess) nft(script string) error { return nftRun(script) }

func (kernelAccess) flushNAT(a netip.Addr) {
	_, _ = conntrackDelete(CTFilter{InsideGlobal: a, Zone: -1})
}

func (kernelAccess) isUp(name string) (bool, int) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return false, 0
	}
	return ifc.Flags&net.FlagUp != 0, ifc.Index
}

func (kernelAccess) setUp(name string, up bool) error { return kernelTunnelOps{}.setUp(name, up) }

func (kernelAccess) ip(args ...string) error {
	out, err := execRunner(append([]string{"ip"}, args...)...)
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (kernelAccess) sysctl(key, val string) (string, error) {
	old, err := readSysctl(key)
	if err != nil || old == val {
		return old, err
	}
	return old, writeSysctl(key, val)
}

// clatBPF is the eBPF program on a CLAT device.
type clatBPF struct{ b *bpfNAT64 }

func (kernelAccess) newCLATFast(index int, s clatSnap) (clatFast, error) {
	b := &bpfNAT64{map6: -1, map4: -1, stats: -1, prog: -1, ifindex: index}
	var err error
	if b.stats, err = bpfMapNew(bpfMapArray, 4, 8, 2); err != nil {
		return nil, err
	}
	f := &clatBPF{b}
	if err := f.load(s); err != nil {
		b.close()
		return nil, err
	}
	return f, nil
}

func (f *clatBPF) load(s clatSnap) error {
	if s.plat.Bits() != 96 && s.plat.Bits() != 64 || s.own.Bits() != 96 && s.own.Bits() != 128 {
		return errors.New("it takes a /96 or /64 NAT64 prefix, and a /96 or one address as the source")
	}
	code, err := nat64Program(nat64ProgSpec{mapd: s.mapd, prefix: s.plat, clat: s.own, clat4: s.own4, mtu4: int32(s.mtu4()),
		ifindex: int32(f.b.ifindex), stats: f.b.stats}).assemble()
	if err != nil {
		return err
	}
	fd, err := bpfProgNew(bpfProgSchedCl, code, "clat")
	if err != nil {
		return err
	}
	if err := tcAttachEgress(f.b.ifindex, fd, "clat"); err != nil {
		syscall.Close(fd)
		return err
	}
	if f.b.prog >= 0 {
		syscall.Close(f.b.prog)
	}
	f.b.prog = fd
	return nil
}

func (f *clatBPF) counters() (v6to4, v4to6 uint64) { return f.b.counters() }
func (f *clatBPF) close()                          { f.b.close() }
