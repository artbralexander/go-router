package main

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

// Reserve one exact filter handle. Never flush clsact or another priority.
func applyFlows(iface string, rules []flowRule) error {
	dev, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	ifindex := dev.Index
	s, err := newNLSock()
	if err != nil {
		return err
	}
	defer s.Close()
	f := tcMsg(ifindex, 0x464c, 0xfffffff2, 0xbffe0000|uint32(htons(3)))
	if len(rules) == 0 {
		err = s.request(syscall.RTM_DELTFILTER, 0, f)
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENODEV) {
			return nil
		}
		return err
	}
	code, err := flowProgram(rules)
	if err != nil {
		return err
	}
	prog, err := bpfProgNew(bpfProgSchedCl, code, "bgp_flow")
	if err != nil {
		return err
	}
	defer syscall.Close(prog)
	q := rtattr(tcMsg(ifindex, 0xffff0000, 0xfffffff1, 0), 1, []byte("clsact\x00"))
	if err := s.request(syscall.RTM_NEWQDISC, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, q); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("clsact qdisc: %w", err)
	}
	var opts []byte
	opts = rtattr(opts, 6, nlU32(uint32(prog)))
	opts = rtattr(opts, 7, []byte("bgp_flow"+"\x00"))
	opts = rtattr(opts, 8, nlU32(1)) // direct action

	f = rtattr(f, 1, []byte("bpf\x00"))
	f = rtattr(f, 2|0x8000, opts)
	if err := s.request(syscall.RTM_NEWTFILTER, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, f); err != nil {
		return fmt.Errorf("tc bpf filter: %w", err)
	}
	return nil
}
