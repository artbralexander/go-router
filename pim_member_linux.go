//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"syscall"
)

// openGroupMember makes the router a member of a group on an interface, from one source or
// (s invalid) from any, until it is closed: the kernel sends the reports.
func openGroupMember(ifc *ifaceInfo, g, s netip.Addr) (io.Closer, error) {
	const joinGroup, joinSourceGroup = 42, 46 // MCAST_JOIN_GROUP, MCAST_JOIN_SOURCE_GROUP
	family, level := syscall.AF_INET, syscall.IPPROTO_IP
	if g.Is6() {
		family, level = syscall.AF_INET6, syscall.IPPROTO_IPV6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	// struct group_req and group_source_req: the interface, then sockaddr_storages
	b := make([]byte, 8, 8+256)
	binary.NativeEndian.PutUint32(b, uint32(ifc.Index))
	storage := func(a netip.Addr) {
		x := make([]byte, 128)
		if a.Is6() {
			putSockaddr6(x, a)
		} else {
			binary.NativeEndian.PutUint16(x, syscall.AF_INET)
			copy(x[4:], a.AsSlice())
		}
		b = append(b, x...)
	}
	storage(g)
	opt := joinGroup
	if s.IsValid() {
		storage(s)
		opt = joinSourceGroup
	}
	if err := setsockoptBytes(fd, level, opt, b); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("join %s: %w", g, err)
	}
	return newSockFD(fd)
}
