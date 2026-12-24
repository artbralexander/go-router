package main

// XFRM messages for crypto maps (docs/ipsec.md, "Crypto maps").
//
// Outbound, the ordered list of a map (cmap_box.go) becomes policies bound to the
// interface: protect with the SAs of one flow, named by their reqid, block, or bypass.
// Inbound the kernel does not know the interface when it looks for a policy, so there is
// one policy per IP version that lets packets in with and without ESP. What an SA may
// carry is in the SA's own selector, which the kernel compares with every packet that
// comes out of it. That a protected packet does not come in without ESP is the work of
// the nftables shield (cmap_shield.go).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	cmapPrioBase  = 0x43000000 // behind the policies of protected GRE tunnels (xfrm_gre.go)
	cmapPrioStep  = 1024       // per item of the list
	cmapPrioBlock = 1000       // within an item: behind the clients of a dynamic map
	cmapPrioIn    = cmapPrioBase | 0xffff00
)

const (
	cmapProtect = iota + 1
	cmapBlock
	cmapBypass
)

func isCMapPrio(p uint32) bool { return p&ipsecIfIDMask == cmapPrioBase }

// cmapPolicy is an outbound policy.
type cmapPolicy struct {
	Box           cmapBox
	ICMPv6        uint8 // a bypass for this type
	Action        int
	Prio          uint32
	Local, Remote netip.Addr
	Reqid         uint32
	Transport     bool
}

// cmapTable is what one map wants on its interfaces.
type cmapTable struct {
	Name     string
	Ifaces   []string
	V6       bool
	Policies []cmapPolicy
}

// cmapItemPrio is the precedence of an item, or of a part of it: the smaller part wins.
func cmapItemPrio(i int, part *cmapBox) uint32 {
	p := uint32(cmapPrioBase + (i+1)*cmapPrioStep)
	if part == nil {
		return p + cmapPrioBlock
	}
	return p + uint32(cmapPrioBlock-1-part.size())
}

// cmapNDPolicies keep neighbor discovery out of a map: without it no packet leaves.
func cmapNDPolicies() (out []cmapPolicy) {
	any6 := netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	for t := uint8(133); t <= 137; t++ {
		out = append(out, cmapPolicy{Box: cmapBox{Local: any6, Remote: any6, Proto: 58}, ICMPv6: t, Action: cmapBypass, Prio: cmapPrioBase})
	}
	return out
}

func boxSelector(b cmapBox, src, dst netip.Prefix, sport, dport uint16) []byte {
	s := xfrmSelector(afOf(src.Addr()))
	copy(s, dst.Addr().AsSlice())
	copy(s[16:], src.Addr().AsSlice())
	s[42], s[43], s[44] = byte(dst.Bits()), byte(src.Bits()), b.Proto
	if dport != 0 {
		binary.BigEndian.PutUint16(s[32:], dport)
		s[34], s[35] = 0xff, 0xff
	}
	if sport != 0 {
		binary.BigEndian.PutUint16(s[36:], sport)
		s[38], s[39] = 0xff, 0xff
	}
	return s
}

// selector is what the box selects: of packets that leave, or of those that arrive.
func (b cmapBox) selector(in bool) []byte {
	if in {
		return boxSelector(b, b.Remote, b.Local, b.RPort, b.LPort)
	}
	return boxSelector(b, b.Local, b.Remote, b.LPort, b.RPort)
}

func (p cmapPolicy) selector(ifindex int) []byte {
	s := p.Box.selector(false)
	if p.ICMPv6 != 0 { // the type is where a source port would be
		binary.BigEndian.PutUint16(s[36:], uint16(p.ICMPv6))
		s[38], s[39] = 0xff, 0xff
	}
	binary.NativeEndian.PutUint32(s[48:], uint32(ifindex))
	return s
}

func (p cmapPolicy) encode(ifindex int) []byte {
	b := xfrmPolicyBody(p.selector(ifindex), xfrmPolicyOut, p.Prio)
	switch p.Action {
	case cmapBlock:
		b[161] = xfrmActionBlock
	case cmapProtect:
		b = rtattr(b, xfrmaTmpl, cmapTemplate(p.Local, p.Remote, p.Reqid, p.Transport, false))
	}
	return b
}

func cmapTemplate(src, dst netip.Addr, reqid uint32, transport, optional bool) []byte {
	t := make([]byte, xfrmTmplLen)
	copy(t, dst.AsSlice())
	copy(t[28:], src.AsSlice())
	t[20] = protoESP
	binary.NativeEndian.PutUint16(t[24:], afOf(dst))
	binary.NativeEndian.PutUint32(t[44:], reqid)
	t[48] = xfrmModeTunnel
	if transport {
		t[48] = xfrmModeTransport
	}
	if optional {
		t[50] = 1
	}
	for _, o := range []int{52, 56, 60} {
		binary.NativeEndian.PutUint32(t[o:], ^uint32(0))
	}
	return t
}

// cmapInPolicy lets in what an SA of any peer decrypted, and what was never encrypted.
func cmapInPolicy(v6 bool, dir uint8) []byte {
	family, zero := uint16(afINET), netip.IPv4Unspecified()
	if v6 {
		family, zero = afINET6, netip.IPv6Unspecified()
	}
	return rtattr(xfrmPolicyBody(xfrmSelector(family), dir, cmapPrioIn), xfrmaTmpl, cmapTemplate(zero, zero, 0, false, true))
}

// cmapWanted are the policy messages for the maps, by selector and direction. A selector
// can be there only once in the kernel: the one that comes first in the order wins.
func cmapWanted(list []cmapTable, ifindex func(string) int) (want map[string][]byte, order []string) {
	want = map[string][]byte{}
	prio := map[string]uint32{}
	add := func(sel []byte, dir uint8, p uint32, body []byte) {
		k := string(append([]byte{dir}, sel...))
		if old, ok := prio[k]; !ok {
			order = append(order, k)
		} else if old <= p {
			return
		}
		want[k], prio[k] = body, p
	}
	for _, t := range list {
		for _, name := range t.Ifaces {
			i := ifindex(name)
			if i <= 0 {
				continue
			}
			for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyFwd} {
				b := cmapInPolicy(t.V6, dir)
				add(b[:xfrmSelectorLen], dir, cmapPrioIn, b)
			}
			for _, p := range t.Policies {
				add(p.selector(i), xfrmPolicyOut, p.Prio, p.encode(i))
			}
		}
	}
	return want, order
}

// ownCMapPolicy is ownGREPolicy for the policies here.
func ownCMapPolicy(b []byte) ([]byte, bool) {
	if len(b) < xfrmPolInfoLen || xfrmIfID(b[xfrmPolInfoLen:]) != 0 || !isCMapPrio(binary.NativeEndian.Uint32(b[152:])) {
		return nil, false
	}
	return xfrmPolicySel(b[:xfrmSelectorLen], b[160]), true
}

const (
	xfrmMsgAcquire    = 0x17
	xfrmGroupAcquire  = 1
	xfrmAcquireLen    = 280
	xfrmAcquireSelOff = 40
)

// parseXfrmAcquire reads the kernel's request for an SA: the reqid of the policy's
// template, and the packet that needs it.
func parseXfrmAcquire(b []byte) (reqid uint32, k cmapPkt, err error) {
	if len(b) < xfrmAcquireLen {
		return 0, k, fmt.Errorf("short acquire message: %d bytes", len(b))
	}
	s := b[xfrmAcquireSelOff:]
	switch binary.NativeEndian.Uint16(s[40:]) {
	case afINET:
		k.Dst, k.Src = netip.AddrFrom4([4]byte(s[0:4])), netip.AddrFrom4([4]byte(s[16:20]))
	case afINET6:
		k.Dst, k.Src = netip.AddrFrom16([16]byte(s[0:16])), netip.AddrFrom16([16]byte(s[16:32]))
	default:
		return 0, k, errors.New("acquire of an unknown address family")
	}
	k.DPort, k.SPort, k.Proto = binary.BigEndian.Uint16(s[32:]), binary.BigEndian.Uint16(s[36:]), s[44]
	for a := b[xfrmAcquireLen:]; len(a) >= 4; {
		l, typ := int(binary.NativeEndian.Uint16(a)), binary.NativeEndian.Uint16(a[2:])&0x3fff
		if l < 4 || l > len(a) {
			break
		}
		if typ == xfrmaTmpl && l >= 4+xfrmTmplLen {
			return binary.NativeEndian.Uint32(a[4+44:]), k, nil
		}
		a = a[min((l+3)&^3, len(a)):]
	}
	return 0, k, errors.New("acquire without a template")
}
