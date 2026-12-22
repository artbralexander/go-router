package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"strconv"
	"syscall"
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
	zone := iface
	if iface != "" {
		ifc, err := net.InterfaceByName(iface)
		if err != nil {
			return nil, fmt.Errorf("bfd dial %s: device %s does not exist", peer, iface)
		}
		zone = strconv.Itoa(ifc.Index) // the net package may remember the index of a deleted one
	}
	raddr := &net.UDPAddr{IP: peer.AsSlice(), Port: port}
	if peer.IsLinkLocalUnicast() {
		raddr.Zone = zone
	}
	if !local.IsValid() && peer.IsLinkLocalUnicast() && iface != "" {
		local = linkLocalOf(iface)
	}
	var lastErr error
	for try := 0; try < 20; try++ {
		d := net.Dialer{Control: bfdControl(iface), LocalAddr: &net.UDPAddr{Port: 49152 + rand.Intn(16384)}}
		if local.IsValid() {
			// Pin the source: for a link-local peer the kernel may otherwise pick a
			// global address, which the peer rejects. A link-local source needs its zone.
			d.LocalAddr = &net.UDPAddr{IP: local.AsSlice(), Port: 49152 + rand.Intn(16384)}
			if local.IsLinkLocalUnicast() {
				d.LocalAddr.(*net.UDPAddr).Zone = zone
			}
		}
		c, err := d.Dial("udp", raddr.String())
		if err != nil {
			lastErr = err
			if !errors.Is(err, syscall.EADDRINUSE) {
				break // another port would not help
			}
			continue
		}
		u := c.(*net.UDPConn)
		la, _ := netip.AddrFromSlice(u.LocalAddr().(*net.UDPAddr).IP)
		return &udpBFDSender{c: u, local: la.Unmap()}, nil
	}
	return nil, fmt.Errorf("bfd dial %s: %w", peer, lastErr)
}

type udpBFDListener struct{ c *net.UDPConn }

func (l *udpBFDListener) Recv() ([]byte, netip.Addr, int, bfdTo, error) {
	buf, oob := make([]byte, 1500), make([]byte, 256)
	n, on, _, ap, err := l.c.ReadMsgUDPAddrPort(buf, oob)
	if err != nil {
		return nil, netip.Addr{}, -1, bfdTo{}, err
	}
	to, src := bfdArrivedAt(oob[:on]), ap.Addr()
	if to.ifindex != 0 && src.IsLinkLocalUnicast() && src.Is6() {
		src = src.WithZone(strconv.Itoa(to.ifindex)) // in a VRF, the address names the VRF device
	}
	return buf[:n], src, bfdTTL(oob[:on]), to, nil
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

// linkLocalOf returns the link-local IPv6 address of an interface, or the zero address.
func linkLocalOf(iface string) netip.Addr {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return netip.Addr{}
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ad, ok := netip.AddrFromSlice(ipn.IP); ok && ad.Is6() && ad.IsLinkLocalUnicast() {
				return ad
			}
		}
	}
	return netip.Addr{}
}

// routeSource returns the local address the kernel would use to reach peer in a VRF ("" for
// the default table).
func routeSource(peer netip.Addr, vrf string) netip.Addr {
	d := net.Dialer{}
	if vrf != "" {
		d.Control = bfdControl(vrf)
	}
	c, err := d.Dial("udp", netip.AddrPortFrom(peer, bfdPortMulti).String())
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		if a, ok := netip.AddrFromSlice(ua.IP); ok {
			return a.Unmap()
		}
	}
	return netip.Addr{}
}
