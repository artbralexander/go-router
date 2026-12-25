package main

// XFRM netlink messages (linux/xfrm.h): the kernel's ESP SAs and policies. Portable, so
// that the bytes are unit-tested everywhere; xfrm_linux.go sends them. All structures
// are native-endian except addresses, ports and SPIs.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	xfrmNewSA     = 0x10
	xfrmDelSA     = 0x11
	xfrmGetSA     = 0x12
	xfrmNewPolicy = 0x13
	xfrmDelPolicy = 0x14
	xfrmGetPolicy = 0x15
	xfrmUpdPolicy = 0x19
	xfrmUpdSA     = 0x1a

	xfrmaCrypt     = 2
	xfrmaEncap     = 4
	xfrmaTmpl      = 5
	xfrmaAEAD      = 18
	xfrmaAuthTrunc = 20
	xfrmaReplayESN = 23
	xfrmaLifeCur   = 9
	xfrmaReplayVal = 10
	xfrmaSetMark   = 29
	xfrmaSetMarkM  = 30
	xfrmaIfID      = 31

	xfrmStateNoPMTU  = 4
	xfrmStateUnspec  = 32
	xfrmStateESN     = 128
	xfrmModeTunnel   = 1
	xfrmPolicyIn     = 0
	xfrmPolicyOut    = 1
	xfrmPolicyFwd    = 2
	xfrmSelectorLen  = 56
	xfrmSAInfoLen    = 224
	xfrmPolInfoLen   = 168
	xfrmPolIDLen     = 64
	xfrmTmplLen      = 64
	xfrmReplayMax    = 4096
	udpEncapESPinUDP = 2
	protoESP         = 50

	// ipsecIfIDBase marks the interface IDs of this router's tunnels: SAs and policies
	// with it are ours, also when an earlier run of the daemon made them.
	ipsecIfIDBase = 0x42000000
	ipsecIfIDMask = 0xff000000
)

func isIPsecIfID(id uint32) bool { return id&ipsecIfIDMask == ipsecIfIDBase }

func afOf(a netip.Addr) uint16 {
	if a.Is4() {
		return afINET
	}
	return afINET6
}

// xfrmSelector matches everything of a family (0: of both).
func xfrmSelector(family uint16) []byte {
	b := make([]byte, xfrmSelectorLen)
	binary.NativeEndian.PutUint16(b[40:], family)
	return b
}

func xfrmInfinite(b []byte) {
	for i := range 4 { // soft and hard limits of bytes and packets
		binary.NativeEndian.PutUint64(b[8*i:], ^uint64(0))
	}
}

func xfrmAlg(name string, nums []int, key []byte) []byte {
	b := make([]byte, 64)
	copy(b, name)
	for _, n := range nums {
		b = append(b, nlU32(uint32(n))...)
	}
	return append(b, key...)
}

func xfrmHashName(integ uint16) string {
	return map[uint16]string{integSHA256: "hmac(sha256)", integSHA384: "hmac(sha384)", integSHA512: "hmac(sha512)"}[integ]
}

// xfrmSA is the body of NEWSA and UPDSA.
func xfrmSA(s espSA) ([]byte, error) {
	if s.Src.Is4() != s.Dst.Is4() || s.IfID == 0 && s.Reqid == 0 || s.SPI < 256 || !s.V4 && !s.V6 {
		return nil, errors.New("incomplete SA")
	}
	if len(s.Encr) != s.Suite.Encr.keyLen() || len(s.Integ) != integKeyLen(s.Suite.Integ) || s.Suite.Encr.aead() != (s.Suite.Integ == 0) {
		return nil, errors.New("the keys do not fit the algorithms")
	}
	flags := byte(0)
	family := uint16(0)
	switch {
	case s.V4 && s.V6:
		flags |= xfrmStateUnspec
	case s.V4:
		family = afINET
	default:
		family = afINET6
	}
	if s.ClearDF {
		flags |= xfrmStateNoPMTU
	}
	if s.Suite.ESN {
		flags |= xfrmStateESN
	}
	b := make([]byte, xfrmSAInfoLen)
	copy(b, xfrmSelector(family))
	reqid, mode := s.IfID, byte(xfrmModeTunnel)
	if s.Reqid != 0 {
		reqid = s.Reqid
	}
	if s.IfID == 0 { // a protected GRE tunnel (xfrm_gre.go), or a crypto map
		if s.Transport {
			mode = xfrmModeTransport
		}
		// the kernel checks what comes out against it: a peer cannot send for another
		switch {
		case s.Box.valid(): // a crypto map's (xfrm_cmap.go)
			copy(b, s.Box.selector(s.In))
		case s.Port != 0: // L2TP: our port, at the end that is us
			dir, local, remote := uint8(xfrmPolicyOut), s.SelSrc, s.SelDst
			if s.In {
				dir, local, remote = xfrmPolicyIn, s.SelDst, s.SelSrc
			}
			copy(b, portSelector(local, remote, s.Port, dir))
		default:
			copy(b, greSelector(s.SelSrc, s.SelDst, nil))
		}
		flags &^= xfrmStateUnspec
	}
	copy(b[56:], s.Dst.AsSlice())
	binary.BigEndian.PutUint32(b[72:], s.SPI)
	b[76] = protoESP
	copy(b[80:], s.Src.AsSlice())
	xfrmInfinite(b[96:])
	binary.NativeEndian.PutUint64(b[96+40:], uint64(s.Life.Seconds())) // hard_add_expires
	binary.NativeEndian.PutUint32(b[208:], reqid)
	binary.NativeEndian.PutUint16(b[212:], afOf(s.Dst))
	b[214] = mode
	b[216] = flags

	bits := 8 * len(s.Encr)
	if s.Suite.Encr.aead() {
		b = rtattr(b, xfrmaAEAD, xfrmAlg("rfc4106(gcm(aes))", []int{bits, 128}, s.Encr))
	} else {
		b = rtattr(b, xfrmaCrypt, xfrmAlg("cbc(aes)", []int{bits}, s.Encr))
		n := 8 * len(s.Integ)
		b = rtattr(b, xfrmaAuthTrunc, xfrmAlg(xfrmHashName(s.Suite.Integ), []int{n, n / 2}, s.Integ))
	}
	window := s.Replay
	if !s.In {
		window = 0
		if s.Suite.ESN {
			window = 32 // unused, but the kernel wants one
		}
	}
	if s.carry != nil {
		b = rtattr(b, s.carry.replayType, s.carry.replay)
		b = rtattr(b, xfrmaLifeCur, s.carry.used)
	} else if window > 0 {
		words := (window + 31) / 32
		r := make([]byte, 24+4*words)
		binary.NativeEndian.PutUint32(r[0:], uint32(words))
		binary.NativeEndian.PutUint32(r[20:], uint32(window))
		b = rtattr(b, xfrmaReplayESN, r)
	} else if s.Suite.ESN {
		return nil, errors.New("extended sequence numbers need a replay window")
	}
	if s.Encap {
		e := make([]byte, 24)
		binary.NativeEndian.PutUint16(e, udpEncapESPinUDP)
		binary.BigEndian.PutUint16(e[2:], s.SPort)
		binary.BigEndian.PutUint16(e[4:], s.DPort)
		b = rtattr(b, xfrmaEncap, e)
	}
	if s.IfID != 0 {
		b = rtattr(b, xfrmaIfID, nlU32(s.IfID))
	}
	if s.Group {
		if !s.In { // XFRMA_SA_EXTRA_FLAGS: the sequence number may start again
			b = rtattr(b, 24, nlU32(2))
			// The ESP packet keeps its mark, which must be said: otherwise the kernel looks
			// for its route without one. The lower half is not touched
			b = rtattr(b, xfrmaSetMark, nlU32(gkmMark|s.Reqid&(gkmMaxPorts-1)<<16))
			b = rtattr(b, xfrmaSetMarkM, nlU32(0xffff0000))
		}
		return b, nil
	}
	if !s.In {
		// marks of the inner packet (policy routing, multi-WAN) must not route the outer
		b = rtattr(b, xfrmaSetMark, nlU32(0))
		b = rtattr(b, xfrmaSetMarkM, nlU32(^uint32(0)))
	}
	return b, nil
}

// xfrmSAID is the body of GETSA and DELSA.
func xfrmSAID(dst netip.Addr, spi uint32) []byte {
	b := make([]byte, 24)
	copy(b, dst.AsSlice())
	binary.BigEndian.PutUint32(b[16:], spi)
	binary.NativeEndian.PutUint16(b[20:], afOf(dst))
	b[22] = protoESP
	return b
}

// xfrmPolicy is the body of UPDPOLICY: everything of a family that leaves (or enters)
// the tunnel interface must be ESP of this tunnel.
func xfrmPolicy(p ipsecPolicies, dir uint8, sel []byte) []byte {
	b := make([]byte, xfrmPolInfoLen)
	copy(b, sel)
	xfrmInfinite(b[56:])
	b[160] = dir
	src, dst := p.Local, p.Remote
	if dir != xfrmPolicyOut {
		src, dst = dst, src
	}
	t := make([]byte, xfrmTmplLen)
	copy(t, dst.AsSlice())
	t[20] = protoESP
	binary.NativeEndian.PutUint16(t[24:], afOf(dst))
	copy(t[28:], src.AsSlice())
	reqid := p.IfID
	if p.Hosts != nil {
		reqid = p.Reqid
	}
	binary.NativeEndian.PutUint32(t[44:], reqid)
	t[48] = xfrmModeTunnel
	for _, o := range []int{52, 56, 60} {
		binary.NativeEndian.PutUint32(t[o:], ^uint32(0))
	}
	b = rtattr(b, xfrmaTmpl, t)
	return rtattr(b, xfrmaIfID, nlU32(p.IfID))
}

// xfrmSelectors are the selectors of a tunnel's policies in one direction: everything of
// each IP version, or, of a client, its address and each network it may reach.
func xfrmSelectors(p ipsecPolicies, dir uint8) [][]byte {
	var out [][]byte
	if p.Hosts == nil {
		if p.V4 {
			out = append(out, xfrmSelector(afINET))
		}
		if p.V6 {
			out = append(out, xfrmSelector(afINET6))
		}
		return out
	}
	for _, h := range p.Hosts {
		if h.Is4() && !p.V4 || h.Is6() && !p.V6 {
			continue
		}
		for _, n := range p.Nets {
			if n.Addr().Is4() != h.Is4() {
				continue
			}
			src, dst := n, netip.PrefixFrom(h, h.BitLen())
			if dir != xfrmPolicyOut {
				src, dst = dst, src
			}
			b := xfrmSelector(afOf(h))
			copy(b, dst.Addr().AsSlice())
			copy(b[16:], src.Addr().AsSlice())
			b[42], b[43] = byte(dst.Bits()), byte(src.Bits())
			out = append(out, b)
		}
	}
	return out
}

// xfrmPolicyID is the body of DELPOLICY.
func xfrmPolicyID(ifID uint32, dir uint8, sel []byte) []byte {
	b := make([]byte, xfrmPolIDLen)
	copy(b, sel)
	b[60] = dir
	return rtattr(b, xfrmaIfID, nlU32(ifID))
}

func xfrmIfID(attrs []byte) uint32 {
	for len(attrs) >= 4 {
		l, typ := int(binary.NativeEndian.Uint16(attrs)), binary.NativeEndian.Uint16(attrs[2:])&0x3fff
		if l < 4 || l > len(attrs) {
			return 0
		}
		if typ == xfrmaIfID && l >= 8 {
			return binary.NativeEndian.Uint32(attrs[4:])
		}
		attrs = attrs[min((l+3)&^3, len(attrs)):]
	}
	return 0
}

// xfrmSAEntry is what is read back of an SA.
type xfrmSAEntry struct {
	Dst  netip.Addr
	SPI  uint32
	IfID uint32
	Req  uint32
	Use  espUsage
}

// own says whether the SA is this router's, perhaps of an earlier run.
func (e xfrmSAEntry) own() bool { return isIPsecIfID(e.IfID) || e.IfID == 0 && isIPsecIfID(e.Req) }

func parseXfrmSA(b []byte) (xfrmSAEntry, error) {
	if len(b) < xfrmSAInfoLen {
		return xfrmSAEntry{}, fmt.Errorf("short SA message: %d bytes", len(b))
	}
	e := xfrmSAEntry{SPI: binary.BigEndian.Uint32(b[72:]), IfID: xfrmIfID(b[xfrmSAInfoLen:]), Req: binary.NativeEndian.Uint32(b[208:]),
		Use: espUsage{Bytes: binary.NativeEndian.Uint64(b[160:]), Packets: binary.NativeEndian.Uint64(b[168:])}}
	if binary.NativeEndian.Uint16(b[212:]) == afINET {
		e.Dst = netip.AddrFrom4([4]byte(b[56:60]))
	} else {
		e.Dst = netip.AddrFrom16([16]byte(b[56:72]))
	}
	return e, nil
}

func parseXfrmPolicy(b []byte) (ifID uint32, dir uint8, sel []byte, err error) {
	if len(b) < xfrmPolInfoLen {
		return 0, 0, nil, fmt.Errorf("short policy message: %d bytes", len(b))
	}
	return xfrmIfID(b[xfrmPolInfoLen:]), b[160], b[:xfrmSelectorLen], nil
}
