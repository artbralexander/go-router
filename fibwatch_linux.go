//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"syscall"
	"time"
)

// rtnetlink multicast groups (RTMGRP_*).
const (
	rtmgrpLink       = 0x1
	rtmgrpIPv4IfAddr = 0x10
	rtmgrpIPv4Route  = 0x40
	rtmgrpIPv6IfAddr = 0x100
	rtmgrpIPv6Route  = 0x400
	soRcvBufForce    = 33
)

// readKernelEvents sends the kernel's route, link and address notifications to out
// until ctx ends.
func readKernelEvents(ctx context.Context, out chan<- kernelEvent) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("fib monitor: netlink socket: %w", err)
	}
	groups := uint32(rtmgrpLink | rtmgrpIPv4IfAddr | rtmgrpIPv4Route | rtmgrpIPv6IfAddr | rtmgrpIPv6Route)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("fib monitor: netlink bind: %w", err)
	}
	// Withdrawing a full table makes one notification per route: leave room for them.
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvBufForce, 8<<20) != nil {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	}
	// Every route the router installs is announced as RTM_NEWROUTE, which nothing here
	// needs: have the kernel drop those before they are queued. nlmsg_type is at
	// offset 4 in host byte order; the filter loads it big-endian.
	var typ [2]byte
	binary.NativeEndian.PutUint16(typ[:], rtmNewRoute)
	filter := []syscall.SockFilter{
		{Code: 0x28, K: 4}, // ldh [4]
		{Code: 0x15, Jt: 0, Jf: 1, K: uint32(binary.BigEndian.Uint16(typ[:]))}, // jeq RTM_NEWROUTE
		{Code: 0x06, K: 0},       // ret 0: drop
		{Code: 0x06, K: 0x40000}, // ret: keep
	}
	if err := syscall.AttachLsf(fd, filter); err != nil {
		slog.Debug("fib monitor: no socket filter, reading every route notification", "err", err)
	}
	s, err := newSockFD(fd)
	if err != nil {
		return fmt.Errorf("fib monitor: %w", err)
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.Close() })()
	send := func(ev kernelEvent) bool {
		select {
		case out <- ev:
			return true
		case <-ctx.Done():
			return false
		}
	}
	buf := make([]byte, 1<<16)
	for {
		n, _, err := s.recvfrom(buf)
		if err == syscall.ENOBUFS {
			if !send(kernelEvent{kind: kevOverflow}) {
				return nil
			}
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("fib monitor: %w", err)
		}
		at := time.Now()
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			if ev, ok := parseKernelEvent(m.Header.Type, m.Data); ok {
				ev.port, ev.at = m.Header.Pid, at
				if !send(ev) {
					return nil
				}
			}
		}
	}
}
