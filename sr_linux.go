package main

import "syscall"

// mplsKernelLabels lists the labels of a block an earlier process of this router left
// in the kernel's table.
func mplsKernelLabels(b SRBlock) ([]uint32, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	defer nl.Close()
	msgs, err := nl.dump(syscall.RTM_GETROUTE, append([]byte{afMPLS}, make([]byte, 11)...))
	if err != nil {
		return nil, err
	}
	var out []uint32
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWROUTE {
			continue
		}
		if l, ok := parseLFIBRoute(m.Data); ok && l >= b.Lo && l <= b.Hi {
			out = append(out, l)
		}
	}
	return out, nil
}
