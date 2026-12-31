package main

// The kernel side of srv6_mtu.go: a packet socket on each customer port that sees only
// packets too big for the way into SRv6, and an ICMPv6 socket on the same port for the
// answers. The kernel drops the packets themselves.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"
	"unsafe"
)

const (
	packetVnetHdr   = 15 // PACKET_VNET_HDR
	vnetHdrLen      = 10
	icmp6FilterOpt  = 1 // ICMPV6_FILTER
	arphrdEtherType = 1
)

// PathMTU is the smallest path MTU the kernel has learned toward the prefixes.
func (k *srv6Kernel) PathMTU(to []netip.Prefix) int {
	out, err := srv6IP("-6", "route", "show", "cache")
	if err != nil {
		return 0
	}
	return parseSRv6PMTU(string(out), to)
}

type srv6BigPort struct {
	index   int
	devs    map[int]int
	in, out *sockFD
	looks   tokens // route lookups
}

func (p *srv6BigPort) close() { p.in.Close(); p.out.Close() }

// TooBig answers IPv6 packets on the ports that are routed to one of the devices and larger
// than its MTU. Calling it again replaces what was asked for before.
func (k *srv6Kernel) TooBig(ports []string, devs map[int]int) error {
	want := map[string]int{}
	for _, n := range ports {
		if i, err := net.InterfaceByName(n); err == nil {
			want[n] = i.Index
		}
	}
	for n, p := range k.big {
		if want[n] != p.index || !maps.Equal(p.devs, devs) {
			p.close()
			delete(k.big, n)
		}
	}
	var errs []error
	for n, idx := range want {
		if k.big[n] != nil {
			continue
		}
		p, err := openSRv6BigPort(n, idx, devs)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
			continue
		}
		if k.big == nil {
			k.big = map[string]*srv6BigPort{}
		}
		k.big[n] = p
		go p.run(n)
	}
	return errors.Join(errs...)
}

func openSRv6BigPort(name string, index int, devs map[int]int) (*srv6BigPort, error) {
	// protocol 0: nothing arrives before the filter is there and bind names the protocol
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	fail := func(what string, err error) (*srv6BigPort, error) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	var filter []syscall.SockFilter
	for _, f := range srv6BigFilter(slices.Min(slices.Collect(maps.Values(devs)))) {
		filter = append(filter, syscall.SockFilter{Code: uint16(f[0]), Jt: uint8(f[1]), Jf: uint8(f[2]), K: f[3]})
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		return fail("packet socket filter", e)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetVnetHdr, 1); err != nil {
		return fail("PACKET_VNET_HDR", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IPV6), Ifindex: index}); err != nil {
		return fail("packet socket bind", err)
	}
	out, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
	if err != nil {
		return fail("icmpv6 socket", err)
	}
	none := string([]byte("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"))
	if err = syscall.BindToDevice(out, name); err == nil {
		err = syscall.SetsockoptString(out, syscall.IPPROTO_ICMPV6, icmp6FilterOpt, none) // it only sends
	}
	if err != nil {
		syscall.Close(out)
		return fail("icmpv6 socket", err)
	}
	p := &srv6BigPort{index: index, devs: devs, looks: tokens{n: srv6TooBigLooks}}
	if p.in, err = newSockFD(fd); err != nil {
		syscall.Close(out)
		return nil, err
	}
	if p.out, err = newSockFD(out); err != nil {
		p.in.Close()
		return nil, err
	}
	return p, nil
}

func (p *srv6BigPort) run(name string) {
	nl, err := newNLSock()
	if err != nil {
		slog.Warn("no \"packet too big\" for IPv6 packets into SRv6", "interface", name, "err", err)
		return
	}
	defer nl.Close()
	buf := make([]byte, 2048)
	limit := tokens{n: srv6TooBigRate}
	for {
		n, from, err := p.in.recvfrom(buf)
		switch {
		case errors.Is(err, os.ErrClosed):
			return
		case err == syscall.EINTR || err == syscall.ENETDOWN: // the port is down for now
			continue
		case err != nil:
			// the port is gone; the next sync opens a new one if it returns
			slog.Debug("srv6: packet socket", "interface", name, "err", err)
			return
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && n > vnetHdrLen {
			p.answer(nl, &limit, buf[:n], ll)
		}
	}
}

func (p *srv6BigPort) answer(nl *nlSock, limit *tokens, b []byte, ll *syscall.SockaddrLinklayer) {
	defer recoverInput("srv6 packet too big", nil)
	if ll.Pkttype != syscall.PACKET_HOST {
		return
	}
	gso := 0
	if b[1] != 0 {
		gso = int(binary.NativeEndian.Uint16(b[4:]))
	}
	b = b[vnetHdrLen:]
	if ll.Hatype == arphrdEtherType {
		if len(b) < 14 {
			return
		}
		b = b[14:]
	}
	least := slices.Min(slices.Collect(maps.Values(p.devs)))
	src, dst, msg := srv6TooBig(b, gso, least)
	if msg == nil {
		return
	}
	// only what the VRF routes into SRv6; large packets to anywhere else come here too, and
	// must not keep the kernel busy
	if !p.looks.take(time.Now()) {
		return
	}
	r, err := nl.query(syscall.RTM_GETROUTE, routeGetMsg(routeGetReq{Dst: dst, Src: src, IIF: p.index}))
	if err != nil || len(r) < 12 {
		return
	}
	v := parseAttrs(r[12:])[rtaOIFAttr]
	if len(v) != 4 {
		return
	}
	mtu, ours := p.devs[int(binary.NativeEndian.Uint32(v))]
	if !ours {
		return
	}
	if mtu != least {
		src, _, msg = srv6TooBig(b, gso, mtu)
	}
	if msg == nil || !limit.take(time.Now()) {
		return
	}
	_ = p.out.sendto(msg, &syscall.SockaddrInet6{Addr: src.As16()})
}
