//go:build !linux

package main

import (
	"net"
	"net/netip"
	"time"
)

// Without the kernel's time stamps, TTL and TOS: enough for development.

type plainTWAMP struct{ net.PacketConn }

func listenTWAMP(dev string, at netip.AddrPort) (twampConn, error) {
	pc, err := listenSvcUDP(at, dev, false)
	if err != nil {
		return nil, err
	}
	return plainTWAMP{pc}, nil
}

func (c plainTWAMP) read(b []byte) (int, twampMeta, error) {
	n, from, err := c.ReadFrom(b)
	return n, twampMeta{from: from}, err
}

func (c plainTWAMP) write(b []byte, to net.Addr, _ int) error {
	_, err := c.WriteTo(b, to)
	return err
}

func twampPrepare(net.Conn, bool) {}

func twampRecv(c net.Conn, b, _ []byte) (int, time.Time, error) {
	n, err := c.Read(b)
	return n, time.Time{}, err
}
