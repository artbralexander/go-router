package main

// The source address of a Relay-forward. Left to the kernel, a Relay-forward sent while
// the upstream interface's global address is still tentative (duplicate address
// detection runs for about a second after the address is added or the link comes up)
// leaves with another interface's address: source selection skips tentative addresses.
// The server answers that address, which it may not be able to reach (in lab/dhcp/pd.sh
// the downstream link's prefix), and the first exchange is lost until the client
// retransmits. So the agent pins the source to a global address of the interface the
// route to the server leaves by, and while the kernel still refuses that address
// (tentative), it retries for a short while before letting the kernel choose.

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// dh6SourceWait is how long a Relay-forward waits for the upstream address to finish
// duplicate address detection (RFC 4862: one probe, RetransTimer 1 s by default).
var dh6SourceWait = 3 * time.Second

// sourceSender is a socket that can send from a chosen local address.
type sourceSender interface {
	sendFrom(b []byte, to netip.AddrPort, ifindex int, src netip.Addr) error
}

// relayUpSource6 is a global address of the interface the route to dst uses (oif when
// the server names one), in VRF device vrf ("" for the default table), or the zero
// address when there is none.
func relayUpSource6(dst netip.Addr, vrf, oif string) netip.Addr {
	if oif == "" {
		req := routeGetReq{Dst: dst}
		if vrf != "" {
			ifc, err := net.InterfaceByName(vrf)
			if err != nil {
				return netip.Addr{}
			}
			req.OIF = ifc.Index
		}
		var l FwdLookup
		if err := kernelRouteGet(req, &l); err != nil || l.Iface == "" {
			return netip.Addr{}
		}
		oif = l.Iface
	}
	info, err := pendingIface6(oif)
	if err != nil {
		return netip.Addr{}
	}
	return pickSource6(info.Addr6, dst)
}

// pickSource6 prefers the global address whose prefix covers dst, then the first.
func pickSource6(addrs []netip.Prefix, dst netip.Addr) netip.Addr {
	var first netip.Addr
	for _, p := range addrs {
		if !p.Addr().IsGlobalUnicast() {
			continue
		}
		if p.Masked().Contains(dst) {
			return p.Addr()
		}
		if !first.IsValid() {
			first = p.Addr()
		}
	}
	return first
}

// sourceNotReady reports the errors of a send from an address the kernel will not use
// yet: EINVAL for a tentative IPV6_PKTINFO source, EADDRNOTAVAIL for a missing one.
func sourceNotReady(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

// sendUp6 sends a Relay-forward to a server from the upstream interface's address.
func (r *dhcpRelay) sendUp6(conn dhcpConn, b []byte, to netip.AddrPort, idx int, vrf, oif string) error {
	ss, ok := conn.(sourceSender)
	var src netip.Addr
	if ok && r.upSrc6 != nil {
		src = r.upSrc6(to.Addr(), vrf, oif)
	}
	if !src.IsValid() {
		return conn.send(b, to, idx)
	}
	err := ss.sendFrom(b, to, idx, src)
	if err == nil || !sourceNotReady(err) {
		return err
	}
	r.count("source-wait6")
	r.log.Debug("upstream address not ready, waiting", "source", src, "server", to.Addr(), "err", err)
	pkt := append([]byte(nil), b...)
	go func() {
		deadline := time.Now().Add(dh6SourceWait)
		for time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			err := ss.sendFrom(pkt, to, idx, src)
			if err == nil {
				return
			}
			if !sourceNotReady(err) {
				r.log.Warn("relay to DHCPv6 server", "server", to.Addr(), "err", err)
				return
			}
		}
		r.log.Debug("upstream address still not ready, kernel picks the source", "source", src)
		if err := conn.send(pkt, to, idx); err != nil {
			r.log.Warn("relay to DHCPv6 server", "server", to.Addr(), "err", err)
		}
	}()
	return nil
}
