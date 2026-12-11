package main

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
)

// udpBFDSender sends from a fixed source port in 49152-65535 (RFC 5881 4).
type udpBFDSender struct {
	c     *net.UDPConn
	local netip.Addr
}

func (s *udpBFDSender) Send(b []byte) error   { _, err := s.c.Write(b); return err }
func (s *udpBFDSender) LocalAddr() netip.Addr { return s.local }
func (s *udpBFDSender) Close()                { s.c.Close() }

func dialBFD(peer, local netip.Addr, iface string, multi bool) (bfdSender, error) {
	port := bfdPortSingle
	if multi {
		port = bfdPortMulti
	}
	raddr := &net.UDPAddr{IP: peer.AsSlice(), Port: port}
	if peer.IsLinkLocalUnicast() {
		raddr.Zone = iface
	}
	var lastErr error
	for try := 0; try < 20; try++ {
		d := net.Dialer{Control: bfdControl(iface), LocalAddr: &net.UDPAddr{Port: 49152 + rand.Intn(16384)}}
		// A link-local source is left to the kernel: binding it needs a zone and the
		// address may still be tentative; the device binding already picks the right one.
		if local.IsValid() && !local.IsLinkLocalUnicast() {
			d.LocalAddr = &net.UDPAddr{IP: local.AsSlice(), Port: 49152 + rand.Intn(16384)}
		}
		c, err := d.Dial("udp", raddr.String())
		if err != nil {
			lastErr = err
			continue
		}
		u := c.(*net.UDPConn)
		la, _ := netip.AddrFromSlice(u.LocalAddr().(*net.UDPAddr).IP)
		return &udpBFDSender{c: u, local: la.Unmap()}, nil
	}
	return nil, fmt.Errorf("bfd dial %s: %w", peer, lastErr)
}

type udpBFDListener struct{ c *net.UDPConn }

func (l *udpBFDListener) Recv() ([]byte, netip.Addr, int, error) {
	buf, oob := make([]byte, 1500), make([]byte, 128)
	n, on, _, ap, err := l.c.ReadMsgUDPAddrPort(buf, oob)
	if err != nil {
		return nil, netip.Addr{}, -1, err
	}
	return buf[:n], ap.Addr(), bfdTTL(oob[:on]), nil
}
func (l *udpBFDListener) Close() { l.c.Close() }

func listenBFD(port int) (bfdListener, error) {
	lc := net.ListenConfig{Control: bfdListenControl}
	pc, err := lc.ListenPacket(context.Background(), "udp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, err
	}
	return &udpBFDListener{c: pc.(*net.UDPConn)}, nil
}
