package main

// XFRM messages for "tunnel protection" on GRE tunnels (docs/ipsec.md). The tunnel stays
// an ordinary GRE device; policies select its packets by outer addresses, protocol 47
// and GRE key, and want them encrypted by the SAs of one peer:
//
//   - per peer, "protect" policies: out and in, with a template that names the peer's
//     SAs by their reqid;
//   - per tunnel, a "shield" with less precedence: it blocks every GRE packet of the
//     tunnel that no protect policy covers, in both directions. The tunnel's unit
//     installs it before it makes the device and removes it after the device is gone, so
//     no packet of a protected tunnel ever leaves in clear, or is taken in clear.
//
// They have no interface ID; the top byte of the reqid (SAs) and of the priority
// (policies) says that they are this router's.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	xfrmPrioProtect = ipsecIfIDBase            // lower numbers win
	xfrmPrioShield  = ipsecIfIDBase | 0xffff00 // behind every protect policy
	// The kernel takes two policies with the same selector for one, whatever their
	// priority. The user field is part of that comparison and matches nothing.
	xfrmShieldUser    = 0x42
	xfrmActionBlock   = 1
	protoGRE          = 47
	protoUDP          = 17
	xfrmModeTransport = 0
)

// ipsecShield is one GRE tunnel's block policy. Remote is not valid for a multipoint
// tunnel: any far end.
type ipsecShield struct {
	Local, Remote netip.Addr
	Key           uint32 // 0 as well for a tunnel without a key: the kernel sees no difference
	Port          uint16 // not GRE but UDP at this port of ours: L2TP
}

func (s ipsecShield) String() string {
	r := "any"
	if s.Remote.IsValid() {
		r = s.Remote.String()
	}
	if s.Port != 0 {
		return fmt.Sprintf("%s port %d to %s", s.Local, s.Port, r)
	}
	return fmt.Sprintf("%s to %s key %d", s.Local, r, s.Key)
}

// greSelector selects GRE from src to dst; an address that is not valid is any. A nil
// key is any key.
func greSelector(src, dst netip.Addr, key *uint32) []byte {
	family := uint16(afINET)
	if src.Is6() || dst.Is6() {
		family = afINET6
	}
	b := xfrmSelector(family)
	if dst.IsValid() {
		copy(b, dst.AsSlice())
		b[42] = byte(dst.BitLen())
	}
	if src.IsValid() {
		copy(b[16:], src.AsSlice())
		b[43] = byte(src.BitLen())
	}
	b[44] = protoGRE
	if key != nil { // the kernel puts the halves of the key where ports go
		binary.BigEndian.PutUint16(b[36:], uint16(*key>>16))
		binary.BigEndian.PutUint16(b[32:], uint16(*key))
		b[34], b[35], b[38], b[39] = 0xff, 0xff, 0xff, 0xff
	}
	return b
}

func xfrmPolicyBody(sel []byte, dir uint8, prio uint32) []byte {
	b := make([]byte, xfrmPolInfoLen)
	copy(b, sel)
	xfrmInfinite(b[56:])
	binary.NativeEndian.PutUint32(b[152:], prio)
	b[160] = dir
	return b
}

// greDirSelector is a protect or shield selector for one direction. Inbound over IPv6 it
// takes every key: the kernel looks for the key at the wrong place when extension headers
// come before GRE (Linux itself sends a tunnel encapsulation limit there), so a selector
// with a key would let clear packets with such headers past the shield.
func greDirSelector(local, remote netip.Addr, key uint32, port uint16, dir uint8) []byte {
	if port != 0 {
		return portSelector(local, remote, port, dir)
	}
	if dir == xfrmPolicyOut {
		return greSelector(local, remote, &key)
	}
	if local.Is6() {
		return greSelector(remote, local, nil)
	}
	return greSelector(remote, local, &key)
}

// portSelector selects UDP between our port and any port of the other end, for one
// direction.
func portSelector(local, remote netip.Addr, port uint16, dir uint8) []byte {
	src, dst, at := remote, local, 32 // destination port
	if dir == xfrmPolicyOut {
		src, dst, at = local, remote, 36 // source port
	}
	b := greSelector(src, dst, nil)
	b[44] = protoUDP
	binary.BigEndian.PutUint16(b[at:], port)
	b[at+2], b[at+3] = 0xff, 0xff
	return b
}

// xfrmGREPolicy is a protect policy.
func xfrmGREPolicy(p ipsecPolicies, dir uint8, key uint32) []byte {
	b := xfrmPolicyBody(greDirSelector(p.Local, p.Host, key, p.Port, dir), dir, xfrmPrioProtect)
	t := make([]byte, xfrmTmplLen)
	src, dst := p.Local, p.Remote
	if dir != xfrmPolicyOut {
		src, dst = dst, src
	}
	t[20] = protoESP
	binary.NativeEndian.PutUint16(t[24:], afOf(dst))
	if p.Transport {
		t[48] = xfrmModeTransport
	} else {
		copy(t, dst.AsSlice())
		copy(t[28:], src.AsSlice())
		t[48] = xfrmModeTunnel
	}
	binary.NativeEndian.PutUint32(t[44:], p.Reqid)
	for _, o := range []int{52, 56, 60} {
		binary.NativeEndian.PutUint32(t[o:], ^uint32(0))
	}
	return rtattr(b, xfrmaTmpl, t)
}

func shieldSelector(s ipsecShield, dir uint8) []byte {
	sel := greDirSelector(s.Local, s.Remote, s.Key, s.Port, dir)
	user := uint32(xfrmShieldUser)
	if s.Local.Is6() { // shared tunnels differ by nothing else
		user = max(user+s.Key, 1)
	}
	binary.NativeEndian.PutUint32(sel[52:], user)
	return sel
}

func xfrmShieldPolicy(s ipsecShield, dir uint8) []byte {
	b := xfrmPolicyBody(shieldSelector(s, dir), dir, xfrmPrioShield)
	b[161] = xfrmActionBlock
	return b
}

// xfrmPolicySel is the body of DELPOLICY for a policy without an interface ID.
func xfrmPolicySel(sel []byte, dir uint8) []byte {
	b := make([]byte, xfrmPolIDLen)
	copy(b, sel)
	b[60] = dir
	return b
}

// ownGREPolicy says whether a policy read from the kernel is one of these, and gives the
// body that deletes it.
func ownGREPolicy(b []byte) ([]byte, bool) {
	if len(b) < xfrmPolInfoLen || xfrmIfID(b[xfrmPolInfoLen:]) != 0 || b[44] != protoGRE && b[44] != protoUDP || !isIPsecIfID(binary.NativeEndian.Uint32(b[152:])) {
		return nil, false
	}
	return xfrmPolicySel(b[:xfrmSelectorLen], b[160]), true
}
