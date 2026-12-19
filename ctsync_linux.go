//go:build linux

package main

// The kernel side of conntrack synchronisation (ctsync.go): the ctnetlink event
// reader, dump, create and update, and the UDP socket on the sync link.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

const nfnlgrpCTUpdate = 2

// ctsKernel is the kernel's table, over one ctnetlink socket for writes.
type ctsKernel struct{ s *nlSock }

func newCTSKernel() (ctsBackendCloser, error) {
	s, err := newNLSockProto(netlinkNetfilter)
	if err != nil {
		return nil, err
	}
	return &ctsKernel{s: s}, nil
}

func (k *ctsKernel) close() { k.s.Close() }

func (k *ctsKernel) dump() ([]ctsEntry, error) {
	s, err := newNLSockProto(netlinkNetfilter)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	var out []ctsEntry
	for _, fam := range []byte{syscall.AF_INET, syscall.AF_INET6} {
		msgs, err := s.dump(ctMsgGet, []byte{fam, 0, 0, 0})
		if err != nil {
			return nil, fmt.Errorf("conntrack dump: %w", err)
		}
		for _, m := range msgs {
			if e, err := parseCTEntry(m.Data); err == nil {
				out = append(out, ctsFromCT(&e, ctTCPInfo(m.Data)))
			}
		}
	}
	return out, nil
}

func (k *ctsKernel) create(e *ctsEntry, markMask, minTimeout uint32) error {
	err := k.s.request(ctMsgNew, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, encodeCTSCreate(e, markMask, minTimeout))
	if errors.Is(err, syscall.EEXIST) {
		return errCTSExists
	}
	return err
}

func (k *ctsKernel) update(e *ctsEntry, markMask, timeout uint32) error {
	return k.s.request(ctMsgNew, 0, encodeCTSUpdate(e, markMask, timeout))
}

// runCTSyncEvents feeds the kernel's conntrack events to the engine until ctx ends.
func runCTSyncEvents(ctx context.Context, s *ctSync) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return fmt.Errorf("conntrack sync: ctnetlink socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, 33 /* SO_RCVBUFFORCE */, 16<<20)
	groups := uint32(1<<(nfnlgrpCTNew-1) | 1<<(nfnlgrpCTUpdate-1) | 1<<(nfnlgrpCTDestroy-1))
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("conntrack sync: ctnetlink bind: %w", err)
	}
	sock, err := newSockFD(fd)
	if err != nil {
		return err
	}
	defer sock.Close()
	defer context.AfterFunc(ctx, func() { sock.Close() })()
	buf := make([]byte, 1<<16)
	for {
		n, _, err := sock.recvfrom(buf)
		if err == syscall.ENOBUFS {
			s.overflow() // events were lost: the peer gets the whole table
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("conntrack sync: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			e, err := parseCTEntry(m.Data)
			if err != nil {
				continue
			}
			s.event(ctsFromCT(&e, ctTCPInfo(m.Data)), m.Header.Type == ctMsgDelete)
		}
		s.flush()
	}
}

// ctsUDP is the sync socket: bound to the sync interface (so to its VRF), unicast
// to the peer or multicast to 225.0.0.50 on the link.
type ctsUDP struct {
	c    *net.UDPConn
	to   *net.UDPAddr
	peer netip.Addr
}

func ctsListen(cfg *CTSyncConfig) (ctsConn, error) {
	dev, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return nil, err
	}
	network, laddr := "udp4", fmt.Sprintf("0.0.0.0:%d", cfg.port())
	to := &net.UDPAddr{IP: net.ParseIP(ctsMulticast), Port: cfg.port()}
	var peer netip.Addr
	if cfg.Peer != "" {
		peer, _ = netip.ParseAddr(cfg.Peer)
		to = net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer, uint16(cfg.port())))
		if peer.Is6() && !peer.Is4In6() {
			network, laddr = "udp6", fmt.Sprintf("[::]:%d", cfg.port())
		}
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			f := int(fd)
			if serr = syscall.BindToDevice(f, dev.Name); serr != nil {
				return
			}
			_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, 33 /* SO_RCVBUFFORCE */, 8<<20)
			if cfg.Peer != "" {
				return
			}
			grp := [4]byte(net.ParseIP(ctsMulticast).To4())
			mr := &syscall.IPMreqn{Multiaddr: grp, Ifindex: int32(dev.Index)}
			if serr = syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mr); serr != nil {
				return
			}
			if serr = syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, &syscall.IPMreqn{Ifindex: int32(dev.Index)}); serr != nil {
				return
			}
			_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
			_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), network, laddr)
	if err != nil {
		return nil, fmt.Errorf("conntrack sync: listen on %s port %d: %w", cfg.Interface, cfg.port(), err)
	}
	return &ctsUDP{c: pc.(*net.UDPConn), to: to, peer: peer}, nil
}

func (u *ctsUDP) send(b []byte) error {
	_, err := u.c.WriteToUDP(b, u.to)
	return err
}

func (u *ctsUDP) close() { u.c.Close() }

func (u *ctsUDP) recv(ctx context.Context, input func(b []byte, from string)) error {
	defer context.AfterFunc(ctx, func() { u.c.Close() })()
	buf := make([]byte, 65536)
	for {
		n, from, err := u.c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("conntrack sync: %w", err)
		}
		if u.peer.IsValid() && from.Addr().Unmap() != u.peer.Unmap() {
			continue
		}
		input(buf[:n], from.Addr().Unmap().String())
	}
}
