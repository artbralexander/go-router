package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// OSPFv2 packet and LSA encoding (RFC 2328).

const (
	ospfHello = 1
	ospfDBD   = 2
	ospfLSR   = 3
	ospfLSU   = 4
	ospfAck   = 5

	lsaRouter     = 1
	lsaNetwork    = 2
	lsaSummary    = 3
	lsaASBRSum    = 4
	lsaExternal   = 5
	lsaNSSA       = 7
	lsaOpaqueLink = 9 // link-local opaque (RFC 5250), carries the grace LSA

	maxAge        = 3600
	lsRefreshTime = 1800
	maxAgeDiff    = 900
	initialSeq    = int32(-0x7fffffff) // 0x80000001
	maxSeq        = int32(0x7fffffff)

	optE  = 0x02
	optNP = 0x08 // NSSA: N bit in hellos, P bit in type 7 LSAs
	optO  = 0x40 // opaque LSAs understood (RFC 5250)

	ddI  = 0x04
	ddM  = 0x02
	ddMS = 0x01
)

var (
	allSPFRouters = netip.MustParseAddr("224.0.0.5")
	allDRouters   = netip.MustParseAddr("224.0.0.6")
)

// pktConn is a per-interface raw IP socket.
type pktConn interface {
	Send(dst netip.Addr, pkt []byte) error
	Recv(buf []byte) ([]byte, netip.Addr, netip.Addr, error)
	Join(ifc *ifaceInfo, group netip.Addr) error
	Leave(ifc *ifaceInfo, group netip.Addr) error
	Close() error
}

// ipChecksum is the 16-bit ones' complement checksum.
func ipChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// fletcherChecksum computes the ISO 8473 checksum used by OSPF LSAs and IS-IS LSPs.
// off is the offset of the 2-byte checksum field within buf; it is zeroed first.
func fletcherChecksum(buf []byte, off int) uint16 {
	buf[off], buf[off+1] = 0, 0
	c0, c1 := 0, 0
	for _, b := range buf {
		c0 = (c0 + int(b)) % 255
		c1 = (c1 + c0) % 255
	}
	x := ((len(buf)-off-1)*c0 - c1) % 255
	if x <= 0 {
		x += 255
	}
	y := 510 - c0 - x
	if y > 255 {
		y -= 255
	}
	return uint16(x)<<8 | uint16(y)
}

// fletcherValid verifies a buffer whose checksum field is already filled in.
func fletcherValid(buf []byte) bool {
	c0, c1 := 0, 0
	for _, b := range buf {
		c0 = (c0 + int(b)) % 255
		c1 = (c1 + c0) % 255
	}
	return c0 == 0 && c1 == 0
}

type ospfHeader struct {
	Type     uint8
	RouterID uint32
	Area     uint32
}

func buildOSPF(typ uint8, rid, area uint32, body []byte) []byte {
	b := make([]byte, 24, 24+len(body))
	b[0], b[1] = 2, typ
	binary.BigEndian.PutUint32(b[4:], rid)
	binary.BigEndian.PutUint32(b[8:], area)
	b = append(b, body...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[12:], ipChecksum(b))
	return b
}

func parseOSPF(b []byte) (_ ospfHeader, _ []byte, err error) {
	defer recoverInput("ospf packet", &err)
	var h ospfHeader
	if len(b) < 24 || b[0] != 2 {
		return h, nil, errors.New("bad ospf header")
	}
	l := int(binary.BigEndian.Uint16(b[2:4]))
	if l < 24 || l > len(b) {
		return h, nil, errors.New("bad ospf length")
	}
	b = b[:l]
	au := binary.BigEndian.Uint16(b[14:16]) // verified by openOSPF before parsing
	if au > 2 {
		return h, nil, errors.New("unknown authentication type")
	}
	if au != 2 { // cryptographic authentication carries no checksum
		c := make([]byte, l)
		copy(c, b)
		for i := 16; i < 24; i++ {
			c[i] = 0
		}
		if ipChecksum(c) != 0 {
			return h, nil, errors.New("bad ospf checksum")
		}
	}
	h.Type = b[1]
	h.RouterID = binary.BigEndian.Uint32(b[4:8])
	h.Area = binary.BigEndian.Uint32(b[8:12])
	return h, b[24:], nil
}

// ---------------------------------------------------------------- hello

type ospfHelloPkt struct {
	Mask      netip.Addr
	HelloInt  uint16
	Options   uint8
	Priority  uint8
	DeadInt   uint32
	DR, BDR   netip.Addr
	Neighbors []uint32
}

func encodeHello(h *ospfHelloPkt) []byte {
	b := make([]byte, 20, 20+4*len(h.Neighbors))
	m := h.Mask.As4()
	copy(b[0:], m[:])
	binary.BigEndian.PutUint16(b[4:], h.HelloInt)
	b[6], b[7] = h.Options, h.Priority
	binary.BigEndian.PutUint32(b[8:], h.DeadInt)
	dr, bdr := h.DR.As4(), h.BDR.As4()
	copy(b[12:], dr[:])
	copy(b[16:], bdr[:])
	for _, n := range h.Neighbors {
		b = binary.BigEndian.AppendUint32(b, n)
	}
	return b
}

func decodeHello(b []byte) (_ *ospfHelloPkt, err error) {
	defer recoverInput("ospf hello", &err)
	if len(b) < 20 {
		return nil, errors.New("short hello")
	}
	h := &ospfHelloPkt{
		Mask: addr4(b[0:4]), HelloInt: binary.BigEndian.Uint16(b[4:6]), Options: b[6], Priority: b[7],
		DeadInt: binary.BigEndian.Uint32(b[8:12]), DR: addr4(b[12:16]), BDR: addr4(b[16:20]),
	}
	for i := 20; i+4 <= len(b); i += 4 {
		h.Neighbors = append(h.Neighbors, binary.BigEndian.Uint32(b[i:]))
	}
	return h, nil
}

// ---------------------------------------------------------------- LSAs

// lsaKey identifies an LSA. Area is the flooding scope for router, network,
// summary and NSSA LSAs; it is 0 for AS-external LSAs. It is not on the wire:
// the receiving interface's area supplies it.
type lsaKey struct {
	Type    uint8
	ID, Adv uint32
	Area    uint32
}

type ospfLSA struct {
	lsaKey
	Options  uint8
	Seq      int32
	Checksum uint16
	baseAge  uint16
	at       time.Time
	raw      []byte // complete LSA, header included
}

func (l *ospfLSA) Age() uint16 {
	a := int(l.baseAge) + int(time.Since(l.at)/time.Second)
	if a > maxAge {
		a = maxAge
	}
	return uint16(a)
}

func (l *ospfLSA) body() []byte { return l.raw[20:] }

// wire returns the LSA with its current age (+ transmission delay when sending).
func (l *ospfLSA) wire(delay int) []byte {
	b := make([]byte, len(l.raw))
	copy(b, l.raw)
	a := int(l.Age()) + delay
	if a > maxAge {
		a = maxAge
	}
	binary.BigEndian.PutUint16(b[0:], uint16(a))
	return b
}

func (l *ospfLSA) header() []byte { return l.wire(0)[:20] }

func parseLSAHeader(b []byte) (*ospfLSA, error) {
	if len(b) < 20 {
		return nil, errors.New("short lsa header")
	}
	return &ospfLSA{
		lsaKey:  lsaKey{Type: b[3], ID: binary.BigEndian.Uint32(b[4:8]), Adv: binary.BigEndian.Uint32(b[8:12])},
		Options: b[2], Seq: int32(binary.BigEndian.Uint32(b[12:16])), Checksum: binary.BigEndian.Uint16(b[16:18]),
		baseAge: min(binary.BigEndian.Uint16(b[0:2]), maxAge), at: time.Now(),
	}, nil
}

// parseLSA parses one full LSA from b and returns it plus the bytes consumed.
func parseLSA(b []byte) (_ *ospfLSA, _ int, err error) {
	defer recoverInput("ospf lsa", &err)
	l, err := parseLSAHeader(b)
	if err != nil {
		return nil, 0, err
	}
	n := int(binary.BigEndian.Uint16(b[18:20]))
	if n < 20 || n > len(b) {
		return nil, 0, errors.New("bad lsa length")
	}
	l.raw = append([]byte(nil), b[:n]...)
	return l, n, nil
}

func (l *ospfLSA) checksumOK() bool {
	return fletcherValid(l.raw[2:])
}

// buildLSA assembles and checksums an LSA.
func buildLSA(k lsaKey, opts uint8, seq int32, body []byte) *ospfLSA {
	b := make([]byte, 20, 20+len(body))
	b[2], b[3] = opts, k.Type
	binary.BigEndian.PutUint32(b[4:], k.ID)
	binary.BigEndian.PutUint32(b[8:], k.Adv)
	binary.BigEndian.PutUint32(b[12:], uint32(seq))
	b = append(b, body...)
	binary.BigEndian.PutUint16(b[18:], uint16(len(b)))
	cs := fletcherChecksum(b[2:], 14)
	binary.BigEndian.PutUint16(b[16:], cs)
	return &ospfLSA{lsaKey: k, Options: opts, Seq: seq, Checksum: cs, at: time.Now(), raw: b}
}

// lsaCompare returns >0 if a is newer than b, <0 if older, 0 if the same instance (RFC 2328 13.1).
func lsaCompare(a, b *ospfLSA) int {
	if a.Seq != b.Seq {
		if a.Seq > b.Seq {
			return 1
		}
		return -1
	}
	if a.Checksum != b.Checksum {
		if a.Checksum > b.Checksum {
			return 1
		}
		return -1
	}
	aa, ba := a.Age(), b.Age()
	if aa == maxAge && ba != maxAge {
		return 1
	}
	if ba == maxAge && aa != maxAge {
		return -1
	}
	d := int(aa) - int(ba)
	if d > maxAgeDiff {
		return -1
	}
	if d < -maxAgeDiff {
		return 1
	}
	return 0
}

type routerLink struct {
	ID, Data uint32
	Type     uint8
	Metric   uint16
}

const (
	linkP2P     = 1
	linkTransit = 2
	linkStub    = 3
	linkVirtual = 4
)

func encodeRouterLSA(flags uint8, links []routerLink) []byte {
	b := []byte{flags, 0}
	b = binary.BigEndian.AppendUint16(b, uint16(len(links)))
	for _, l := range links {
		b = binary.BigEndian.AppendUint32(b, l.ID)
		b = binary.BigEndian.AppendUint32(b, l.Data)
		b = append(b, l.Type, 0)
		b = binary.BigEndian.AppendUint16(b, l.Metric)
	}
	return b
}

func decodeRouterLSA(body []byte) (flags uint8, links []routerLink) {
	defer recoverInput("ospf router lsa", nil)
	if len(body) < 4 {
		return 0, nil
	}
	flags = body[0]
	n := int(binary.BigEndian.Uint16(body[2:4]))
	b := body[4:]
	for i := 0; i < n && len(b) >= 12; i++ {
		l := routerLink{ID: binary.BigEndian.Uint32(b[0:]), Data: binary.BigEndian.Uint32(b[4:]), Type: b[8],
			Metric: binary.BigEndian.Uint16(b[10:])}
		tos := int(b[9])
		links = append(links, l)
		skip := 12 + 4*tos
		if len(b) < skip {
			break
		}
		b = b[skip:]
	}
	return flags, links
}

func decodeNetworkLSA(body []byte) (mask uint32, routers []uint32) {
	defer recoverInput("ospf network lsa", nil)
	if len(body) < 4 {
		return 0, nil
	}
	mask = binary.BigEndian.Uint32(body)
	for i := 4; i+4 <= len(body); i += 4 {
		routers = append(routers, binary.BigEndian.Uint32(body[i:]))
	}
	return mask, routers
}

type externalLSA struct {
	Mask    uint32
	E2      bool
	Metric  uint32
	FwdAddr uint32
	Tag     uint32
	DN      bool // the DN bit of the LSA's options, for a translated one (ospf_pe.go)
}

func decodeExternalLSA(body []byte) (externalLSA, bool) {
	defer recoverInput("ospf external lsa", nil)
	if len(body) < 16 {
		return externalLSA{}, false
	}
	return externalLSA{
		Mask:    binary.BigEndian.Uint32(body[0:]),
		E2:      body[4]&0x80 != 0,
		Metric:  uint32(body[5])<<16 | uint32(body[6])<<8 | uint32(body[7]),
		FwdAddr: binary.BigEndian.Uint32(body[8:]),
		Tag:     binary.BigEndian.Uint32(body[12:]),
	}, true
}

func encodeExternalLSA(mask uint32, metric uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, mask)
	b = append(b, 0x80, byte(metric>>16), byte(metric>>8), byte(metric))
	b = binary.BigEndian.AppendUint32(b, 0) // forwarding address
	b = binary.BigEndian.AppendUint32(b, 0) // route tag
	return b
}
