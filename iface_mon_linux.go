//go:build linux

package main

import (
	"context"
	"fmt"
	"syscall"
)

// readLinkEvents sends the kernel's link notifications (RTM_NEWLINK, RTM_DELLINK) to
// out until ctx ends.
func readLinkEvents(ctx context.Context, out chan<- linkEvent) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("link monitor: netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: rtmgrpLink}); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("link monitor: netlink bind: %w", err)
	}
	s, err := newSockFD(fd)
	if err != nil {
		return fmt.Errorf("link monitor: %w", err)
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.Close() })()
	buf := make([]byte, 1<<16)
	for {
		n, _, err := s.recvfrom(buf)
		if err == syscall.ENOBUFS {
			continue // the periodic sample catches up
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("link monitor: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			ev, ok := parseLinkEvent(m.Header.Type, m.Data)
			if !ok {
				continue
			}
			select {
			case out <- ev:
			case <-ctx.Done():
				return nil
			}
		}
	}
}
