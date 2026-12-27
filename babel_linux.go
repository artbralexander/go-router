package main

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Babel's socket: one per interface, bound to the device, so that it also works for a
// member of a VRF. Everything is IPv6 between link-local addresses; IPv4 routes travel in it.

type linuxBabelConn struct {
	c    *net.UDPConn
	zone string
}

func openBabelSocket(d *babelLink) (babelConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = babelSockopts(int(fd), d) }); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp6", netip.AddrPortFrom(netip.IPv6Unspecified(), babelPort).String())
	if err != nil {
		return nil, err
	}
	u := pc.(*net.UDPConn)
	_ = u.SetReadBuffer(1 << 20)
	return &linuxBabelConn{u, d.Name}, nil
}

func babelSockopts(f int, d *babelLink) error {
	set := syscall.SetsockoptInt
	if err := set(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return err
	}
	if err := syscall.BindToDevice(f, d.Name); err != nil {
		return err
	}
	_ = set(f, syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, 0xc0)
	_ = set(f, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 0)
	_ = set(f, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 1)
	for _, o := range [][2]int{{syscall.IPV6_MULTICAST_HOPS, 1}, {syscall.IPV6_MULTICAST_IF, d.Index}, {syscall.IPV6_RECVPKTINFO, 1}} {
		if err := set(f, syscall.IPPROTO_IPV6, o[0], o[1]); err != nil {
			return err
		}
	}
	return syscall.SetsockoptIPv6Mreq(f, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP,
		&syscall.IPv6Mreq{Multiaddr: babelGroup.As16(), Interface: uint32(d.Index)})
}

func (c *linuxBabelConn) Send(dst netip.AddrPort, b []byte) error {
	_, err := c.c.WriteToUDPAddrPort(b, netip.AddrPortFrom(dst.Addr().WithZone(c.zone), dst.Port()))
	return err
}

func (c *linuxBabelConn) Recv(b []byte) (int, netip.AddrPort, bool, time.Time, error) {
	var oob [128]byte
	n, on, _, from, err := c.c.ReadMsgUDPAddrPort(b, oob[:])
	at := time.Now()
	group := false
	if msgs, e := syscall.ParseSocketControlMessage(oob[:on]); e == nil {
		for _, m := range msgs {
			if m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_PKTINFO && len(m.Data) >= 16 {
				group = netip.AddrFrom16([16]byte(m.Data[:16])).IsMulticast()
			}
		}
	}
	return n, from, group, at, err
}

func (c *linuxBabelConn) Close() error { return c.c.Close() }

// babelDropLeftovers deletes the Babel routes of a process that crashed (babelLeftover).
func babelDropLeftovers(table uint32) {
	nl, err := newNLSock()
	if err != nil {
		slog.Warn("babel: routes of an earlier process not looked for", "err", err)
		return
	}
	defer nl.Close()
	msgs, err := nl.dump(syscall.RTM_GETROUTE, make([]byte, 12)) // struct rtmsg, every family
	if err != nil {
		slog.Warn("babel: routes of an earlier process not looked for", "err", err)
		return
	}
	gone, failed := 0, 0
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWROUTE {
			continue
		}
		if del, ok := babelLeftover(m.Data, table); ok {
			if err := nl.request(syscall.RTM_DELROUTE, 0, del); err != nil {
				failed++
			} else {
				gone++
			}
		}
	}
	if gone+failed > 0 {
		slog.Info("babel: removed the routes of an earlier process", "table", table, "routes", gone, "failed", failed)
	}
}
