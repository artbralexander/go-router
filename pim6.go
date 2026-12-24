package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// What PIM does differently for IPv6 (RFC 7761 with IPv6 addresses, RFC 3956). The
// engine is the one of IPv4: routers know each other by link-local address, hosts speak
// MLD, messages have the IPv6 pseudo-header in their checksum, and a group address may
// name its RP.

// pimChecksum6 is the checksum of a PIM message between two addresses, computed over
// the first n bytes and a pseudo-header with that length (RFC 7761 4.9). A message with
// a right checksum gives 0.
func pimChecksum6(src, dst netip.Addr, b []byte, n int) uint16 {
	h := make([]byte, 40, 40+n+1)
	copy(h, src.AsSlice())
	copy(h[16:], dst.AsSlice())
	binary.BigEndian.PutUint32(h[32:], uint32(n))
	h[39] = pimProto
	return ipChecksum(append(h, b[:n]...))
}

// pimSeal6 writes the checksum of an encoded message for its addresses.
func pimSeal6(src, dst netip.Addr, b []byte) []byte {
	b = append([]byte(nil), b...)
	b[2], b[3] = 0, 0
	n := len(b)
	if b[0]&0x0f == pimRegister {
		n = min(n, 8)
	}
	binary.BigEndian.PutUint16(b[2:], pimChecksum6(src, dst, b, n))
	return b
}

func pimParse6(src, dst netip.Addr, b []byte) (typ byte, body []byte, err error) {
	defer recoverInput("pim packet", &err)
	if len(b) < 4 {
		return 0, nil, errPIMShort
	}
	if b[0]>>4 != 2 {
		return 0, nil, errors.New("not PIM version 2")
	}
	typ = b[0] & 0x0f
	// a Register may have either checksum: some routers cover the whole message
	if pimChecksum6(src, dst, b, len(b)) != 0 && (typ != pimRegister || len(b) < 8 || pimChecksum6(src, dst, b, 8) != 0) {
		return 0, nil, errors.New("PIM checksum")
	}
	return typ, b[4:], nil
}

func (p *PIM) parse(r pimRx) (byte, []byte, error) {
	if p.v6 {
		return pimParse6(r.src, r.dst, r.data)
	}
	return pimParse(r.data)
}

// multicastPIM sends a message to every PIM router on the link.
func (p *PIM) multicastPIM(i *pimIface, msg []byte) {
	if p.v6 {
		msg = pimSeal6(i.addr(), allPIMRouters6, msg)
	}
	_ = i.conn.Send(p.allRouters(), msg)
}

// uniSource chooses the source of a unicast message over IPv6: a global address of the
// interface toward the destination, else any of the router's.
func (p *PIM) uniSource(to netip.Addr) (best netip.Addr) {
	if r, ok := p.rpfFor(to); ok && len(r.ifc.ifc.Addr6) > 0 {
		return r.ifc.ifc.Addr6[0].Addr()
	}
	for a := range p.own {
		if a.Is6() && a.IsGlobalUnicast() && (!best.IsValid() || a.Less(best)) {
			best = a
		}
	}
	return best
}

// ssmGroup6: ff3x::/32 is source-specific (RFC 4607).
func ssmGroup6(g netip.Addr) bool {
	b := g.As16()
	return b[0] == 0xff && b[1]>>4 == 3 && b[2] == 0 && b[3] == 0
}

// embeddedRP reads the RP out of a group address with the R flag (RFC 3956): ff7x:0RLL:
// prefix, with the RP's interface identifier R, 1 to 15, after LL bits of prefix.
func embeddedRP(g netip.Addr) (rp netip.Addr, ok bool) {
	b := g.As16()
	if b[0] != 0xff || b[1]>>4 != 7 {
		return rp, false
	}
	riid, plen := b[2]&15, int(b[3])
	if riid == 0 || plen < 1 || plen > 64 {
		return rp, false
	}
	var a [16]byte
	copy(a[:8], b[4:12])
	net := netip.PrefixFrom(netip.AddrFrom16(a), plen).Masked().Addr().As16()
	net[15] = riid
	rp = netip.AddrFrom16(net)
	return rp, rp.IsGlobalUnicast()
}

// embedded is the RP a group names, if this instance follows it. The router serves
// groups that name one of its addresses only when it is configured as that RP.
func (p *PIM) embedded(g netip.Addr) (netip.Addr, bool) {
	if !p.v6 || p.cfg.NoEmbeddedRP {
		return netip.Addr{}, false
	}
	rp, ok := embeddedRP(g)
	if !ok {
		return rp, false
	}
	if p.isLocal(rp) {
		for _, r := range p.rps {
			if r.addr == rp {
				return rp, true
			}
		}
		return netip.Addr{}, false
	}
	return rp, true
}

// resolvePIM6 finds an interface for PIM over IPv6; its address is the link-local one,
// which must have passed duplicate address detection.
func resolvePIM6(name string, keep func(string) bool) (*ifaceInfo, error) {
	info, err := resolveIface6In(name, keep)
	if err != nil {
		return nil, err
	}
	if !linkRunning(info.Name) {
		return nil, fmt.Errorf("%s is down", info.Name)
	}
	if info.Loop || !info.LL.IsValid() {
		return nil, fmt.Errorf("%s has no IPv6 link-local address", info.Name)
	}
	if addrTentative(info.Name, info.LL) {
		return nil, fmt.Errorf("the link-local address of %s is not ready", info.Name)
	}
	info.Addr = info.LL
	return info, nil
}

// encodeMLD is encodeQuery for IPv6.
func (g *igmpIface) encodeMLD(group netip.Addr, resp time.Duration, sources []netip.Addr, qrv byte) (netip.Addr, []byte) {
	dst := allNodesGroup6
	if group.IsValid() {
		dst = group
	}
	return dst, encodeMLDQuery(group, resp, true, qrv, igmpFloatCode(int(g.qi.Seconds())), sources)
}

// ---- the kernel's structures (linux/mroute6.h)

func putSockaddr6(b []byte, a netip.Addr) {
	binary.NativeEndian.PutUint16(b, 10) // AF_INET6
	copy(b[8:24], a.AsSlice())
}

// mif6ctl is a struct mif6ctl: an interface, or the Register one.
func mif6ctl(vif, ifindex int, register bool) []byte {
	b := make([]byte, 12)
	binary.NativeEndian.PutUint16(b, uint16(vif))
	b[3] = 1
	if register {
		b[2] = 1 // MIFF_REGISTER
	} else {
		binary.NativeEndian.PutUint16(b[4:], uint16(ifindex))
	}
	return b
}

// mf6cctl is a struct mf6cctl: a forwarding entry.
func mf6cctl(src, grp netip.Addr, iif int, oifs []int) []byte {
	b := make([]byte, 92)
	putSockaddr6(b, src)
	putSockaddr6(b[28:], grp)
	binary.NativeEndian.PutUint16(b[56:], uint16(iif))
	var set [8]uint32
	for _, o := range oifs {
		if o >= 0 && o < maxVIFs {
			set[o/32] |= 1 << (o % 32)
		}
	}
	for i, w := range set {
		binary.NativeEndian.PutUint32(b[60+4*i:], w)
	}
	return b
}

// parseMRT6Msg reads an upcall: a struct mrt6msg, followed by the packet when that is
// for the Register interface.
func parseMRT6Msg(b []byte) (e mrEvent, ok bool) {
	if len(b) < 40 || b[0] != 0 {
		return e, false
	}
	e = mrEvent{Vif: int(binary.NativeEndian.Uint16(b[2:])),
		Src: netip.AddrFrom16([16]byte(b[8:24])), Grp: netip.AddrFrom16([16]byte(b[24:40]))}
	switch b[1] {
	case 1:
		e.Kind = mrNoCache
	case 2:
		e.Kind = mrWrongVIF
	case 3:
		e.Kind, e.Pkt = mrWholePkt, append([]byte(nil), b[40:]...)
		return e, len(e.Pkt) >= 40
	default:
		return e, false
	}
	return e, true
}
