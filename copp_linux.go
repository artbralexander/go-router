package main

import (
	"encoding/binary"
	"log/slog"
	"net/netip"
	"syscall"
)

// establishedTCP lists the established TCP connections of this host, in every VRF.
func establishedTCP() []coppTCP {
	s, err := newNLSockProto(4) // NETLINK_SOCK_DIAG
	if err != nil {
		slog.Debug("control plane policing: no sock_diag", "err", err)
		return nil
	}
	defer s.Close()
	var out []coppTCP
	for _, fam := range []byte{syscall.AF_INET, syscall.AF_INET6} {
		req := inetDiagReq(fam, syscall.IPPROTO_TCP)
		binary.NativeEndian.PutUint32(req[4:], 1<<1) // TCP_ESTABLISHED only
		msgs, err := s.dump(20, req)                 // SOCK_DIAG_BY_FAMILY
		if err != nil {
			slog.Debug("control plane policing: sockets", "err", err)
			continue
		}
		for _, m := range msgs {
			e, ok := parseInetDiag(m.Data, syscall.IPPROTO_TCP)
			if !ok {
				continue
			}
			l, err1 := netip.ParseAddrPort(e.Local)
			r, err2 := netip.ParseAddrPort(e.Remote)
			if err1 == nil && err2 == nil {
				out = append(out, coppTCP{l, r})
			}
		}
	}
	return out
}
