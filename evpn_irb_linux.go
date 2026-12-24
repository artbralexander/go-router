//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Gateways and hosts of VNIs in the Linux kernel: linuxEVPNDataplane implements
// irbDataplane.

const (
	iflaBrportNeighSuppress = 32
	nudIncomplete           = 0x01
	nudStale                = 0x04
	nudProbe                = 0x10
	nudFailed               = 0x20
	ntfRouter               = 0x80
	packetOutgoing          = 4
)

// makeSVI creates a VNI's bridge before the EVPN instance starts.
func makeSVI(name string) (bool, error) {
	if _, err := ifIndex(name); err == nil {
		return false, nil
	}
	nl, err := newNLSock()
	if err != nil {
		return false, err
	}
	defer nl.Close()
	d := &linuxEVPNDataplane{nl: nl}
	if err := d.createLink(name, "bridge", nil); err != nil {
		return false, fmt.Errorf("create bridge %s: %w", name, err)
	}
	idx, err := ifIndex(name)
	if err != nil {
		return false, err
	}
	alias := evpnBridgeAlias
	if isL2VPNDevice(name) { // a bridge domain's
		alias = l2vpnAlias
	}
	return true, nl.request(syscall.RTM_NEWLINK, 0, linkAliasBody(idx, alias))
}

func gwTCInfo() uint32 { return gwTCPrio<<16 | uint32(htons(0x0003)) }

func (d *linuxEVPNDataplane) Gateway(v *evpnVNI, mac net.HardwareAddr, addrs []netip.Addr) error {
	var errs []error
	if len(addrs) == 0 {
		for _, parent := range []uint32{tcIngressParent, tcEgressParent} {
			if err := d.nl.request(syscall.RTM_DELTFILTER, 0, tcMsg(v.vxIdx, 1, parent, gwTCInfo())); err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENODEV) {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	a, err := gwFilterProgram(mac, addrs)
	if err != nil {
		return err
	}
	code, err := a.assemble()
	if err != nil {
		return err
	}
	prog, err := bpfProgNew(bpfProgSchedCl, code, gwProgName)
	if err != nil {
		return err
	}
	defer syscall.Close(prog) // the filters keep it
	q := rtattr(tcMsg(v.vxIdx, 0xffff0000, 0xfffffff1, 0), 1, []byte("clsact\x00"))
	if err := d.nl.request(syscall.RTM_NEWQDISC, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, q); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("clsact qdisc: %w", err)
	}
	for _, parent := range []uint32{tcIngressParent, tcEgressParent} {
		opts := rtattr(nil, 6, nlU32(uint32(prog)))
		opts = rtattr(opts, tcaBPFName, []byte(gwProgName+"\x00"))
		opts = rtattr(opts, 8, nlU32(1)) // direct action
		f := rtattr(tcMsg(v.vxIdx, 1, parent, gwTCInfo()), tcaKind, []byte("bpf\x00"))
		f = rtattr(f, tcaOptions|nlaFNested, opts)
		if err := d.nl.request(syscall.RTM_NEWTFILTER, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, f); err != nil {
			return fmt.Errorf("tc bpf filter: %w", err)
		}
	}
	return nil
}

func (d *linuxEVPNDataplane) Suppress(v *evpnVNI, on bool) error {
	b := ifinfomsg(v.vxIdx, 0, 0)
	b[0] = syscall.AF_BRIDGE
	val := []byte{0}
	if on {
		val[0] = 1
	}
	b = rtattr(b, iflaProtInfo|nlaFNested, rtattr(nil, iflaBrportNeighSuppress, val))
	return d.nl.request(syscall.RTM_SETLINK, 0, b)
}

func (d *linuxEVPNDataplane) SVIMAC(v *evpnVNI) (net.HardwareAddr, error) {
	i, err := net.InterfaceByName(v.bridge)
	if err != nil {
		return nil, err
	}
	return i.HardwareAddr, nil
}

// ---------------------------------------------------------------- neighbour table

func (d *linuxEVPNDataplane) Hosts() (map[int][]hostNeigh, error) {
	out := map[int][]hostNeigh{}
	for _, fam := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		msgs, err := d.nl.dump(syscall.RTM_GETNEIGH, ndmsgFamily(fam, 0, 0, 0))
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Type != syscall.RTM_NEWNEIGH || len(m.Data) < 12 || m.Data[0] != fam {
				continue
			}
			state := binary.NativeEndian.Uint16(m.Data[8:10])
			attrs := parseAttrs(m.Data[12:])
			a, ok := netip.AddrFromSlice(attrs[ndaDst])
			mac := attrs[ndaLLAddr]
			ext := m.Data[10]&ntfExtLearned != 0
			if !ok || len(mac) != 6 || state&(nudIncomplete|nudFailed) != 0 || state == 0 || state&nudNoARP != 0 && !ext {
				continue // the last: multicast addresses and the like
			}
			idx := int(int32(binary.NativeEndian.Uint32(m.Data[4:8])))
			out[idx] = append(out[idx], hostNeigh{IP: a, MAC: net.HardwareAddr(mac).String(), Stale: state&nudStale != 0, Probe: state&nudProbe != 0,
				Router: m.Data[10]&ntfRouter != 0, Ext: ext})
		}
	}
	return out, nil
}

func (d *linuxEVPNDataplane) hostEntry(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool, state uint16, flags uint8) error {
	fam := uint8(syscall.AF_INET)
	if a.Is6() {
		fam = syscall.AF_INET6
	}
	if router && a.Is6() {
		flags |= ntfRouter
	}
	b := rtattr(ndmsgFamily(fam, v.brIdx, state, flags), ndaDst, a.AsSlice())
	return d.nl.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, rtattr(b, ndaLLAddr, mac))
}

func (d *linuxEVPNDataplane) AddHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool) error {
	return d.hostEntry(v, a, mac, router, nudNoARP, ntfExtLearned)
}

func (d *linuxEVPNDataplane) LearnHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool) error {
	return d.hostEntry(v, a, mac, router, nudStale, 0)
}

func (d *linuxEVPNDataplane) ProbeHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool) error {
	return d.hostEntry(v, a, mac, router, nudProbe, 0)
}

func (d *linuxEVPNDataplane) DelHost(v *evpnVNI, a netip.Addr) error {
	fam := uint8(syscall.AF_INET)
	if a.Is6() {
		fam = syscall.AF_INET6
	}
	return d.nl.request(syscall.RTM_DELNEIGH, 0, rtattr(ndmsgFamily(fam, v.brIdx, 0, 0), ndaDst, a.AsSlice()))
}

// ---------------------------------------------------------------- listener

func (d *linuxEVPNDataplane) Listen(v *evpnVNI, heard func(arpHeard)) func() {
	done := make(chan struct{})
	var wg sync.WaitGroup
	for _, p := range v.ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			listenPort(p, done, heard)
		}()
	}
	return func() { close(done); wg.Wait() }
}

// listenPort reads the ARP and ND messages arriving on a port until done. The port may
// go and come back (a port-channel that is made again).
func listenPort(port string, done <-chan struct{}, heard func(arpHeard)) {
	logged := false
	for {
		s, err := openARPSock(port)
		if err == nil {
			logged = false
			stop := make(chan struct{})
			go func() {
				select {
				case <-done:
				case <-stop:
				}
				s.Close()
			}()
			buf := make([]byte, 512)
			for {
				n, from, rerr := s.recvfrom(buf)
				if rerr != nil {
					break // closed, or ENETDOWN: open it again
				}
				if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == packetOutgoing {
					continue
				}
				if h, ok := parseARP(buf[:n]); ok && dot1xAdmitsFrame(port, buf[:n]) { // port access control
					heard(h)
				}
			}
			close(stop)
		} else if !logged && !errors.Is(err, syscall.ENODEV) {
			logged = true
			slog.Warn("arp and nd of hosts are not followed: addresses are learned from the neighbour table only", "proto", "evpn", "if", port, "err", err)
		}
		select {
		case <-done:
			return
		case <-time.After(time.Second):
		}
	}
}

func openARPSock(port string) (*sockFD, error) {
	idx, err := ifIndex(port)
	if err != nil {
		return nil, syscall.ENODEV
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	// the filter comes before the bind, which starts the reception
	var filter []syscall.SockFilter
	for _, x := range arpFilter() {
		filter = append(filter, syscall.SockFilter{Code: uint16(x[0]), Jt: uint8(x[1]), Jf: uint8(x[2]), K: x[3]})
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet socket filter: %w", e)
	}
	// every protocol: the bridge takes the frames before sockets for one protocol see them
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: idx}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	s, err := newSockFD(fd)
	if err == nil {
		s.onPort(port)
	}
	return s, err
}
