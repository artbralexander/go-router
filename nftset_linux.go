//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"time"
)

const soSndBufForce = 32 // SO_SNDBUFFORCE

// nftSetApply sends the changes to the kernel as one transaction.
func nftSetApply(ops []nftSetOp) error {
	msg, ack, err := nftSetBatch(ops)
	if err != nil || msg == nil {
		return err
	}
	s, err := newNLSockProto(netlinkNetfilter)
	if err != nil {
		return err
	}
	defer s.Close()
	// a batch is one datagram: the send buffer must hold it
	if err := syscall.SetsockoptInt(s.fd, syscall.SOL_SOCKET, soSndBufForce, len(msg)+1<<16); err != nil {
		return fmt.Errorf("netlink send buffer: %w", err)
	}
	tv := syscall.NsecToTimeval(int64(2 * time.Minute)) // a loaded machine and a million elements
	_ = syscall.SetsockoptTimeval(s.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	if err := syscall.Sendto(s.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("nftables set: %w", err)
	}
	buf := make([]byte, 65536)
	for {
		n, _, err := syscall.Recvfrom(s.fd, buf, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("nftables set: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Type != syscall.NLMSG_ERROR || len(m.Data) < 4 {
				continue
			}
			if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
				return fmt.Errorf("nftables set: %w", syscall.Errno(-code))
			}
			if m.Header.Seq == ack {
				return nil
			}
		}
	}
}
