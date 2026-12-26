//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// RSVP's sockets. One raw socket per interface with traffic engineering takes the messages
// for this router, and with IP_ROUTER_ALERT those that pass through it: the kernel gives
// them to us instead of forwarding them. A packet socket sends what must go to a certain
// neighbor although it is addressed to the tail.

type rsvpSockets struct {
	t   *TE
	log *slog.Logger

	mu     sync.Mutex
	in     map[string]*rsvpInSock
	out    *sockFD // IPPROTO_RAW: messages without a next hop take the routing table
	link   *sockFD // AF_PACKET
	nl     *nlSock
	macs   map[teMACKey]teMAC
	wait   int // packets that wait for a neighbor's MAC address
	id     uint16
	closed bool
	wg     sync.WaitGroup
	rpf    map[string]bool // reverse path filters made loose
}

type rsvpInSock struct {
	*sockFD
	index int
}

type teMACKey struct {
	ifindex int
	a       netip.Addr
}

type teMAC struct {
	mac net.HardwareAddr
	at  time.Time
}

func newRSVPSockets(t *TE) *rsvpSockets {
	return &rsvpSockets{t: t, log: slog.With("proto", "rsvp"), in: map[string]*rsvpInSock{}, macs: map[teMACKey]teMAC{}, rpf: map[string]bool{}}
}

// run keeps a socket on every interface with traffic engineering.
func (s *rsvpSockets) run(ctx context.Context) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	said := map[string]string{}
	for {
		want := s.t.rsvpIfaces()
		s.mu.Lock()
		for n, x := range s.in {
			if want[n] != x.index {
				x.Close()
				delete(s.in, n)
				s.restoreRPF(n)
			}
		}
		for n, idx := range want {
			if s.in[n] != nil || s.closed {
				continue
			}
			x, err := openRSVPIn(n, idx)
			if err != nil {
				if said[n] != err.Error() {
					s.log.Warn("no socket", "if", n, "err", err)
				}
				said[n] = err.Error()
				continue
			}
			delete(said, n)
			s.in[n] = x
			// a path need not be the way back, and the last hop gets packets without a label
			key := "net/ipv4/conf/" + n + "/rp_filter"
			if v, err := os.ReadFile("/proc/sys/" + key); err == nil && strings.TrimSpace(string(v)) == "1" && writeSysctl(key, "2") == nil {
				s.rpf[n] = true
			}
			s.wg.Add(1)
			go s.receive(n, x)
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func (s *rsvpSockets) restoreRPF(n string) {
	if s.rpf[n] {
		_ = writeSysctl("net/ipv4/conf/"+n+"/rp_filter", "1")
		delete(s.rpf, n)
	}
}

func openRSVPIn(name string, index int) (*rsvpInSock, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, rsvpProto)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	const ipRouterAlert = 5
	err = syscall.BindToDevice(fd, name)
	for _, o := range [][2]int{{ipRouterAlert, 1}, {syscall.IP_HDRINCL, 1}} {
		if err == nil {
			err = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, o[0], o[1])
		}
	}
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	x, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &rsvpInSock{x, index}, nil
}

func (s *rsvpSockets) receive(name string, x *rsvpInSock) {
	defer s.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, _, err := x.recvfrom(buf)
		if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ENETDOWN) {
			continue
		}
		if err != nil {
			return
		}
		if src, ttl, data, ok := readRSVPPacket(buf[:n]); ok {
			s.t.Input(name, src, ttl, slices.Clone(data))
		}
	}
}

// send is called with the manager's lock held: nothing here waits.
func (s *rsvpSockets) send(p rsvpPacket) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	s.id++
	b := p.ipPacket(s.id)
	to := &syscall.SockaddrInet4{Addr: p.Dst.As4()}
	switch {
	case !p.NextHop.IsValid():
		if s.out == nil {
			fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_RAW)
			if err != nil {
				return err
			}
			if s.out, err = newSockFD(fd); err != nil {
				return err
			}
		}
		return sendNow(s.out, b, to)
	case p.Dst == p.NextHop && len(p.Labels) == 0:
		x := s.in[p.Iface]
		if x == nil {
			return fmt.Errorf("no socket on %s yet", p.Iface)
		}
		return sendNow(x.sockFD, b, to)
	}
	ifc, err := net.InterfaceByName(p.Iface)
	if err != nil {
		return err
	}
	proto := uint16(syscall.ETH_P_IP)
	if len(p.Labels) > 0 {
		var st []byte
		for i, l := range p.Labels {
			e := l<<12 | 6<<9 | uint32(p.TTL)
			if i == len(p.Labels)-1 {
				e |= 1 << 8
			}
			st = binary.BigEndian.AppendUint32(st, e)
		}
		proto, b = 0x8847, append(st, b...)
	}
	if ifc.Flags&(net.FlagPointToPoint|net.FlagLoopback) != 0 || len(ifc.HardwareAddr) != 6 {
		return s.frame(ifc.Index, proto, nil, b)
	}
	if mac := s.mac(ifc.Index, p.NextHop); mac != nil {
		return s.frame(ifc.Index, proto, mac, b)
	}
	if s.wait >= 256 {
		return fmt.Errorf("too many messages wait for the MAC address of a neighbor")
	}
	s.wait++
	s.wg.Add(1)
	go s.later(ifc.Index, p.NextHop, proto, b)
	return nil
}

func sendNow(s *sockFD, b []byte, to syscall.Sockaddr) error {
	return s.control(func(fd int) error { return syscall.Sendto(fd, b, syscall.MSG_DONTWAIT, to) })
}

func (s *rsvpSockets) frame(ifindex int, proto uint16, mac net.HardwareAddr, b []byte) error {
	if s.link == nil {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0) // sends only
		if err != nil {
			return err
		}
		if s.link, err = newSockFD(fd); err != nil {
			return err
		}
	}
	to := &syscall.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifindex, Halen: uint8(len(mac))}
	copy(to.Addr[:], mac)
	return sendNow(s.link, b, to)
}

// later sends a frame once the kernel knows the neighbor.
func (s *rsvpSockets) later(ifindex int, nh netip.Addr, proto uint16, b []byte) {
	defer s.wg.Done()
	for i := range 10 {
		time.Sleep(time.Duration(20*(i+1)) * time.Millisecond)
		s.mu.Lock()
		mac := s.mac(ifindex, nh)
		if s.closed || mac != nil || i == 9 {
			if mac != nil && !s.closed {
				_ = s.frame(ifindex, proto, mac, b)
			} else if !s.closed {
				s.log.Warn("message not sent: the neighbor does not answer ARP", "neighbor", nh)
			}
			s.wait--
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
	}
}

// mac looks a neighbor up in the kernel's table, and has the kernel ask for it if it is not
// there. Caller holds mu.
func (s *rsvpSockets) mac(ifindex int, a netip.Addr) net.HardwareAddr {
	k := teMACKey{ifindex, a}
	if m, ok := s.macs[k]; ok && time.Since(m.at) < 10*time.Second {
		return m.mac
	}
	if s.nl == nil {
		var err error
		if s.nl, err = newNLSock(); err != nil {
			s.log.Warn("netlink", "err", err)
			return nil
		}
	}
	msgs, err := s.nl.dump(syscall.RTM_GETNEIGH, ndmsgFamily(syscall.AF_INET, 0, 0, 0))
	if err != nil {
		return nil
	}
	now := time.Now()
	maps.DeleteFunc(s.macs, func(_ teMACKey, m teMAC) bool { return now.Sub(m.at) > 10*time.Second })
	for _, m := range msgs {
		d := m.Data
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(d) < 12 || d[0] != syscall.AF_INET {
			continue
		}
		const nudUsable = 0xde // not incomplete, failed or none
		at := parseAttrs(d[12:])
		x, ok := netip.AddrFromSlice(at[ndaDst])
		if ok && len(at[ndaLLAddr]) == 6 && binary.NativeEndian.Uint16(d[8:])&nudUsable != 0 && len(s.macs) < 4096 {
			s.macs[teMACKey{int(binary.NativeEndian.Uint32(d[4:])), x}] = teMAC{net.HardwareAddr(slices.Clone(at[ndaLLAddr])), now}
		}
	}
	m := s.macs[k].mac
	// also for a known one: it may be old
	const ntfUse = 1
	_ = s.nl.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE, rtattr(ndmsgFamily(syscall.AF_INET, ifindex, 0, ntfUse), ndaDst, a.AsSlice()))
	return m
}

func (s *rsvpSockets) close() {
	s.mu.Lock()
	s.closed = true
	for n, x := range s.in {
		x.Close()
		s.restoreRPF(n)
	}
	for _, x := range []*sockFD{s.out, s.link} {
		if x != nil {
			x.Close()
		}
	}
	s.mu.Unlock()
	s.wg.Wait()
	if s.nl != nil {
		s.nl.Close()
	}
}

// setTunnelCarrier shows on the devices whether the tunnels have a path.
func setTunnelCarrier(up map[string]bool) {
	for n, v := range up {
		b := "0"
		if v {
			b = "1"
		}
		p := "/sys/class/net/" + n + "/carrier"
		if old, err := os.ReadFile(p); err != nil || strings.TrimSpace(string(old)) != b {
			_ = os.WriteFile(p, []byte(b), 0)
		}
	}
}
