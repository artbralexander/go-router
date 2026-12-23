package main

// Attaching the classifier of fhrp_vmac.go. Several groups of an interface share the
// priority, each under its own handle.

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"syscall"
)

func vmacFilter(ifindex int, handle uint32) []byte {
	return tcMsg(ifindex, handle, tcParentIngress, uint32(vmacTCPrio)<<16|uint32(htons(syscall.ETH_P_ALL)))
}

func vmacAttach(ifindex int, handle uint32, mac []byte, vips []netip.Addr) error {
	code, err := vmacProgram(mac, vips).assemble()
	if err != nil {
		return err
	}
	prog, err := bpfProgNew(bpfProgSchedCl, code, vmacProgName)
	if err != nil {
		return err
	}
	defer syscall.Close(prog) // the filter keeps it
	s, err := newNLSock()
	if err != nil {
		return err
	}
	defer s.Close()
	q := rtattr(tcMsg(ifindex, 0xffff0000, 0xfffffff1, 0), 1, []byte("clsact\x00"))
	if err := s.request(syscall.RTM_NEWQDISC, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, q); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("clsact qdisc: %w", err)
	}
	var opts []byte
	opts = rtattr(opts, 6, nlU32(uint32(prog)))
	opts = rtattr(opts, 7, []byte(vmacProgName+"\x00"))
	opts = rtattr(opts, 8, nlU32(1)) // direct action
	f := vmacFilter(ifindex, handle)
	f = rtattr(f, 1, []byte("bpf\x00"))
	f = rtattr(f, 2|0x8000, opts)
	if err := s.request(syscall.RTM_NEWTFILTER, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, f); err != nil {
		return fmt.Errorf("tc bpf filter: %w", err)
	}
	return nil
}

// vmacDetach removes a group's classifier; none there is not an error.
func vmacDetach(ifindex int, handle uint32) {
	s, err := newNLSock()
	if err != nil {
		return
	}
	defer s.Close()
	err = s.request(syscall.RTM_DELTFILTER, 0, vmacFilter(ifindex, handle))
	if err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENODEV) {
		slog.Warn("removing the classifier of a virtual MAC failed", "ifindex", ifindex, "err", err)
	}
}

// vmacPresent tells whether the group's classifier is still there.
func vmacPresent(ifindex int, handle uint32) bool {
	fs, err := l2tcIngressFilters(ifindex)
	if err != nil {
		return true
	}
	for _, f := range fs {
		if f.Handle == handle && f.Name == vmacProgName {
			return true
		}
	}
	return false
}

// cleanVMAC removes the classifiers a crashed run left behind on every interface.
func cleanVMAC(indexes []int) {
	for _, i := range indexes {
		fs, _ := l2tcIngressFilters(i)
		for _, f := range fs {
			if f.Name == vmacProgName {
				vmacDetach(i, f.Handle)
			}
		}
	}
}
