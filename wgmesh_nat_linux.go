package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// openMNRaw opens the raw sockets of a site: one per IP version, bound to the VRF of the
// underlay when there is one, with WireGuard's mark. The kernel routes, filters and tracks
// what they send like the packets of the WireGuard devices, and what they receive has passed
// the firewall's input chain.
func openMNRaw(device string, mark uint32) (*mnRaw, error) {
	var socks, probes [2]*sockFD
	closeAll := func() {
		for _, s := range append(socks[:], probes[:]...) {
			if s != nil {
				s.Close()
			}
		}
	}
	open := func(fam, typ, proto int) (*sockFD, error) {
		fd, err := syscall.Socket(fam, typ|syscall.SOCK_CLOEXEC, proto)
		if err != nil {
			return nil, err
		}
		if device != "" {
			err = syscall.BindToDevice(fd, device)
		}
		if err == nil && mark != 0 {
			err = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, int(mark))
		}
		if err != nil {
			syscall.Close(fd)
			return nil, err
		}
		return newSockFD(fd)
	}
	for i, fam := range []int{syscall.AF_INET, syscall.AF_INET6} {
		s, err := open(fam, syscall.SOCK_RAW, syscall.IPPROTO_UDP)
		if err != nil {
			if i == 1 {
				break // no IPv6 on this host
			}
			closeAll()
			return nil, fmt.Errorf("raw socket: %w", err)
		}
		socks[i] = s
		err = mnAttach(s, mnFilter(i == 0, []mnKeyID{}))
		if err == nil {
			probes[i], err = open(fam, syscall.SOCK_DGRAM, 0)
		}
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("raw socket: %w", err)
		}
	}
	var mu sync.Mutex
	send := func(port uint16, to netip.AddrPort, b []byte) error {
		i := 0
		if to.Addr().Is6() {
			i = 1
		}
		if socks[i] == nil {
			return syscall.EAFNOSUPPORT
		}
		mu.Lock()
		defer mu.Unlock()
		var src netip.Addr
		// The checksum covers the source address, which the kernel chooses by the route.
		if err := probes[i].control(func(fd int) (err error) { src, err = mnSource(fd, to); return }); err != nil {
			return err
		}
		sa := mnSockaddr(netip.AddrPortFrom(to.Addr(), 0))
		u := mnUDP(src, port, to, b)
		return socks[i].control(func(fd int) error { return syscall.Sendto(fd, u, syscall.MSG_DONTWAIT, sa) })
	}
	serve := func(input func(uint16, netip.AddrPort, []byte) bool) {
		var wg sync.WaitGroup
		for i, s := range socks {
			if s == nil {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, 2048)
				var calm mnCalm
				for {
					n, sa, err := s.recvfrom(buf)
					if err != nil {
						if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ENOBUFS) {
							continue
						}
						return
					}
					b := buf[:n]
					var from netip.Addr
					switch sa := sa.(type) {
					case *syscall.SockaddrInet4:
						from = netip.AddrFrom4(sa.Addr)
						if n < 20 || n < int(b[0]&15)*4 {
							continue
						}
						b = b[int(b[0]&15)*4:]
					case *syscall.SockaddrInet6:
						from = netip.AddrFrom16(sa.Addr)
					}
					if len(b) < 8 || int(binary.BigEndian.Uint16(b[4:])) != len(b) || !from.IsValid() {
						continue
					}
					good := input(binary.BigEndian.Uint16(b[2:]), netip.AddrPortFrom(from, binary.BigEndian.Uint16(b)), b[8:])
					if d := calm.pause(good, time.Now()); d > 0 {
						time.Sleep(d)
					}
				}
			}()
			_ = i
		}
		wg.Wait()
	}
	hear := func(ids []mnKeyID) error {
		if ids == nil {
			ids = []mnKeyID{}
		}
		for i, s := range socks {
			if s == nil {
				continue
			}
			// A kernel with little memory for filters: hear everything that looks like ours.
			if mnAttach(s, mnFilter(i == 0, ids)) != nil {
				if err := mnAttach(s, mnFilter(i == 0, nil)); err != nil {
					return fmt.Errorf("raw socket: filter: %w", err)
				}
			}
		}
		return nil
	}
	return &mnRaw{send: send, serve: serve, hear: hear, Close: closeAll}, nil
}

func mnAttach(s *sockFD, insns [][4]uint32) error {
	filter := make([]syscall.SockFilter, len(insns))
	for i, f := range insns {
		filter[i] = syscall.SockFilter{Code: uint16(f[0]), Jt: uint8(f[1]), Jf: uint8(f[2]), K: f[3]}
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	return s.control(func(fd int) error {
		if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER, uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
			return e
		}
		return nil
	})
}

func mnSockaddr(a netip.AddrPort) syscall.Sockaddr {
	if a.Addr().Is4() {
		return &syscall.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	return &syscall.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
}

// mnSource asks for the source address toward a destination: connect on a UDP socket is a
// route lookup, nothing is sent.
func mnSource(fd int, to netip.AddrPort) (netip.Addr, error) {
	unspec := syscall.RawSockaddr{Family: syscall.AF_UNSPEC} // forget the address of before
	if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&unspec)), unsafe.Sizeof(unspec)); e != 0 {
		return netip.Addr{}, e
	}
	if err := syscall.Connect(fd, mnSockaddr(to)); err != nil {
		return netip.Addr{}, err
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		return netip.Addr{}, err
	}
	switch sa := sa.(type) {
	case *syscall.SockaddrInet4:
		return netip.AddrFrom4(sa.Addr), nil
	case *syscall.SockaddrInet6:
		return netip.AddrFrom16(sa.Addr), nil
	}
	return netip.Addr{}, syscall.EAFNOSUPPORT
}
