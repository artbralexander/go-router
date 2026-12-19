package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
)

// udpFwdListen opens the receiving socket for broadcasts to port on dev.
func udpFwdListen(dev string, port int) (*sockFD, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, o := range []struct{ level, opt int }{
		{syscall.SOL_SOCKET, syscall.SO_REUSEADDR}, {syscall.SOL_SOCKET, syscall.SO_BROADCAST},
		{syscall.IPPROTO_IP, syscall.IP_PKTINFO}, {syscall.IPPROTO_IP, syscall.IP_RECVTTL},
	} {
		if err := syscall.SetsockoptInt(fd, o.level, o.opt, 1); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	if err := syscall.BindToDevice(fd, dev); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("bind to %s: %w", dev, err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: port}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("port %d on %s: %w", port, dev, err)
	}
	return newSockFD(fd)
}

// udpFwdSender opens the raw socket that sends in a VRF ("" the default table).
func udpFwdSender(vrf string) (*sockFD, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_RAW)
	if err != nil {
		return nil, err
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if vrf != "" {
		if err := syscall.BindToDevice(fd, vrf); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("vrf %s: %w", vrf, err)
		}
	}
	return newSockFD(fd)
}

// directedBroadcasts are the broadcast addresses of dev's IPv4 subnets.
func directedBroadcasts(dev string) map[netip.Addr]bool {
	out := map[netip.Addr]bool{netip.AddrFrom4([4]byte{255, 255, 255, 255}): true}
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return out
	}
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip4 := n.IP.To4(); ip4 != nil && len(n.Mask) == 4 || ip4 != nil && len(n.Mask) == 16 {
				m := n.Mask[len(n.Mask)-4:]
				var b [4]byte
				for i := range b {
					b[i] = ip4[i] | ^m[i]
				}
				out[netip.AddrFrom4(b)] = true
			}
		}
	}
	return out
}

func (f *udpForwarder) fail(err error) error {
	f.mu.Lock()
	f.err = err.Error()
	f.mu.Unlock()
	return err
}

// Run forwards until ctx ends.
func (f *udpForwarder) Run(ctx context.Context) error {
	senders := map[string]*sockFD{}
	var socks []*sockFD
	defer func() {
		for _, s := range socks {
			s.Close()
		}
	}()
	for _, targets := range f.plan.Ifaces {
		for _, t := range targets {
			if senders[t.VRF] != nil {
				continue
			}
			s, err := udpFwdSender(t.VRF)
			if err != nil {
				return f.fail(fmt.Errorf("udp forward: sender: %w", err))
			}
			senders[t.VRF] = s
			socks = append(socks, s)
		}
	}
	var wg sync.WaitGroup
	for dev, targets := range f.plan.Ifaces {
		for _, port := range f.plan.Ports {
			s, err := udpFwdListen(dev, port)
			if err != nil {
				return f.fail(fmt.Errorf("udp forward: %w", err))
			}
			socks = append(socks, s)
			wg.Add(1)
			go func() {
				defer wg.Done()
				f.receive(dev, port, s, targets, senders)
			}()
		}
		slog.Info("udp forward: relaying broadcasts", "if", dev, "ports", f.plan.Ports, "helpers", len(targets))
	}
	<-ctx.Done()
	for _, s := range socks {
		s.Close() // wakes the receive loops
	}
	socks = nil
	wg.Wait()
	return nil
}

func (f *udpForwarder) receive(dev string, port int, s *sockFD, targets []udpFwdTarget, senders map[string]*sockFD) {
	buf := make([]byte, 65536)
	oob := make([]byte, 256)
	for {
		var n, oobn int
		var from syscall.Sockaddr
		err := s.read(func(fd int) (e error) {
			n, oobn, _, from, e = syscall.Recvmsg(fd, buf, oob, 0)
			return e
		})
		if err != nil {
			return // closed
		}
		src, ok := from.(*syscall.SockaddrInet4)
		if !ok {
			continue
		}
		var dst netip.Addr
		ttl := 64
		msgs, _ := syscall.ParseSocketControlMessage(oob[:oobn])
		for _, m := range msgs {
			switch {
			case m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_PKTINFO && len(m.Data) >= 12:
				dst = netip.AddrFrom4([4]byte(m.Data[8:12])) // ipi_addr: the header's destination
			case m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_TTL && len(m.Data) >= 4:
				ttl = int(binary.NativeEndian.Uint32(m.Data[:4]))
			}
		}
		if !dst.IsValid() || !directedBroadcasts(dev)[dst] {
			continue // not a broadcast: not ours to forward
		}
		payload := buf[:n]
		srcS := netip.AddrFrom4(src.Addr).String()
		if f.sentRecently(udpFwdKey(srcS, dst.String(), src.Port, port, payload), false) {
			f.count("dropped-loop")
			continue
		}
		f.count("received")
		if ttl <= 1 {
			f.count("dropped-ttl")
			continue
		}
		for _, t := range targets {
			to, err := netip.ParseAddr(t.Addr)
			if err != nil || !to.Is4() {
				continue
			}
			pkt := udpHeaderPacket(src.Addr, to.As4(), src.Port, port, ttl-1, payload)
			f.sentRecently(udpFwdKey(srcS, to.String(), src.Port, port, payload), true)
			if err := senders[t.VRF].sendto(pkt, &syscall.SockaddrInet4{Addr: to.As4()}); err != nil {
				f.count("errors")
				slog.Debug("udp forward: send failed", "if", dev, "to", t.Addr, "err", err)
				continue
			}
			f.count("forwarded")
		}
	}
}
