//go:build linux

package main

// The kernel side of carrier-grade NAT (cgnat_run.go): conntrack events, and the elements
// of a request set.

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"syscall"
	"time"
)

// runCGNEvents feeds the kernel's conntrack events to the engine until ctx ends.
func runCGNEvents(ctx context.Context, g *cgnEngine) error {
	if v, err := readSysctl("net/netfilter/nf_conntrack_events"); err == nil && v == "0" {
		if err := writeSysctl("net/netfilter/nf_conntrack_events", "1"); err != nil {
			slog.Warn("cgnat: net.netfilter.nf_conntrack_events is 0: how full the port blocks are is known only every two minutes", "err", err)
		}
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return fmt.Errorf("cgnat: ctnetlink socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, 33 /* SO_RCVBUFFORCE */, 32<<20)
	groups := uint32(1<<(nfnlgrpCTNew-1) | 1<<(nfnlgrpCTDestroy-1))
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("cgnat: ctnetlink bind: %w", err)
	}
	s, err := newSockFD(fd)
	if err != nil {
		return err
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.Close() })()
	// what happened before the socket listened
	g.due()
	buf := make([]byte, 1<<16)
	for {
		n, _, err := s.recvfrom(buf)
		if err == syscall.ENOBUFS {
			g.due()
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("cgnat: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		now := time.Now()
		g.mu.Lock()
		for _, m := range msgs {
			if len(m.Data) < 4 || m.Data[0] != syscall.AF_INET {
				continue
			}
			if e, err := parseCTEntry(m.Data); err == nil {
				g.event(&e, m.Header.Type == ctMsgDelete, now)
			}
		}
		g.flush(now)
		g.mu.Unlock()
	}
}

// nftSetKeys lists the keys of a set of table ip bgprouter_cgn.
func nftSetKeys(set string) ([][]byte, error) {
	s, err := newNLSockProto(netlinkNetfilter)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	body := []byte{syscall.AF_INET, 0, 0, 0}
	body = rtattr(body, nftaElemListTable, append([]byte(cgnTable), 0))
	body = rtattr(body, nftaElemListSet, append([]byte(set), 0))
	msgs, err := s.dump(nftMsgGetSetElem, body)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, m := range msgs {
		if len(m.Data) >= 4 {
			out = append(out, parseNftKeys(m.Data[4:])...)
		}
	}
	return out, nil
}

func (cgnKernel) asking(set string) ([]uint32, error) {
	keys, err := nftSetKeys(set)
	var out []uint32
	for _, k := range keys {
		if len(k) == 4 {
			out = append(out, binary.BigEndian.Uint32(k))
		}
	}
	return out, err
}
