package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// OSPFv3 packet and LSA encoding (RFC 5340).

const (
	ospf6Version = 3

	// LSA function codes with their flooding scope bits (RFC 5340 A.4.2.1)
	lsa6Router     = 0x2001
	lsa6Network    = 0x2002
	lsa6InterPfx   = 0x2003
	lsa6InterRtr   = 0x2004
	lsa6External   = 0x4005
	lsa6NSSA       = 0x2007
	lsa6Link       = 0x0008
	lsa6Grace      = 0x000b // Grace-LSA (RFC 5187), link-local scope
	lsa6IntraPfx   = 0x2009
	lsa6ScopeLink  = 0x0000
	lsa6ScopeArea  = 0x2000
	lsa6ScopeAS    = 0x4000
	lsa6ScopeMask  = 0x6000
	ospf6OptV6     = 0x01
	ospf6OptE      = 0x02
	ospf6OptR      = 0x10
	ospf6OptN      = 0x08 // NSSA capability (RFC 3101)
	ospf6PfxNU     = 0x01 // no unicast: not used for routing
	ospf6PfxLA     = 0x02 // local address
	ospf6MaxLSAAge = 3600
)

var (
	allSPF6Routers = netip.MustParseAddr("ff02::5")
	allDR6Routers  = netip.MustParseAddr("ff02::6")
)

// ospf6Pkt is the 16-byte OSPFv3 packet header.
type ospf6Header struct {
	Type     uint8
	RouterID uint32
	Area     uint32
	Instance uint8
}

// buildOSPF6 builds a packet with a zero checksum: the kernel fills it in for
// raw sockets with IPV6_CHECKSUM set, and checks it on receipt.
func buildOSPF6(typ uint8, rid, area uint32, inst uint8, body []byte) []byte {
	b := make([]byte, 16, 16+len(body))
	b[0], b[1] = ospf6Version, typ
	binary.BigEndian.PutUint32(b[4:], rid)
	binary.BigEndian.PutUint32(b[8:], area)
	b[14] = inst
	b = append(b, body...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

func parseOSPF6(b []byte) (_ ospf6Header, _ []byte, err error) {
	defer recoverInput("ospfv3 packet", &err)
	var h ospf6Header
	if len(b) < 16 || b[0] != ospf6Version {
		return h, nil, errors.New("bad ospfv3 header")
	}
	l := int(binary.BigEndian.Uint16(b[2:4]))
	if l < 16 || l > len(b) {
		return h, nil, errors.New("bad ospfv3 length")
	}
	h.Type, h.RouterID, h.Area, h.Instance = b[1], binary.BigEndian.Uint32(b[4:8]), binary.BigEndian.Uint32(b[8:12]), b[14]
	return h, b[16:l], nil
}

// ---------------------------------------------------------------- hello

type ospf6Hello struct {
	IfaceID   uint32
	Priority  uint8
	Options   uint32 // 24 bits
	HelloInt  uint16
	DeadInt   uint16
	DR, BDR   uint32
	Neighbors []uint32
}

func encodeHello6(h *ospf6Hello) []byte {
	b := binary.BigEndian.AppendUint32(nil, h.IfaceID)
	b = binary.BigEndian.AppendUint32(b, uint32(h.Priority)<<24|h.Options&0xffffff)
	b = binary.BigEndian.AppendUint16(b, h.HelloInt)
	b = binary.BigEndian.AppendUint16(b, h.DeadInt)
	b = binary.BigEndian.AppendUint32(b, h.DR)
	b = binary.BigEndian.AppendUint32(b, h.BDR)
	for _, n := range h.Neighbors {
		b = binary.BigEndian.AppendUint32(b, n)
	}
	return b
}

func decodeHello6(b []byte) (_ *ospf6Hello, err error) {
	defer recoverInput("ospfv3 hello", &err)
	if len(b) < 20 {
		return nil, errors.New("short hello")
	}
	po := binary.BigEndian.Uint32(b[4:])
	h := &ospf6Hello{IfaceID: binary.BigEndian.Uint32(b), Priority: uint8(po >> 24), Options: po & 0xffffff,
		HelloInt: binary.BigEndian.Uint16(b[8:]), DeadInt: binary.BigEndian.Uint16(b[10:]),
		DR: binary.BigEndian.Uint32(b[12:]), BDR: binary.BigEndian.Uint32(b[16:])}
	for x := b[20:]; len(x) >= 4; x = x[4:] {
		h.Neighbors = append(h.Neighbors, binary.BigEndian.Uint32(x))
	}
	return h, nil
}

// ---------------------------------------------------------------- LSAs

// lsa6Key identifies an LSA. Scope is the area for area-scoped LSAs, the
// interface for link-local ones and 0 for AS-scoped ones; it is not on the wire.
type lsa6Key struct {
	Type    uint16
	ID, Adv uint32
	Scope   uint32
}

type lsa6 struct {
	lsa6Key
	Seq      int32
	Checksum uint16
	baseAge  uint16
	at       time.Time
	raw      []byte
	legacy   *lsa6 // of an extended LSA: its RFC 5340 form, once read (ospf6_ext.go)
	read     bool
}

func (l *lsa6) Age() uint16 {
	a := int(l.baseAge) + int(time.Since(l.at)/time.Second)
	if a > ospf6MaxLSAAge {
		a = ospf6MaxLSAAge
	}
	return uint16(a)
}

func (l *lsa6) body() []byte { return l.raw[20:] }

func (l *lsa6) wire(delay int) []byte {
	b := append([]byte(nil), l.raw...)
	binary.BigEndian.PutUint16(b[0:], uint16(min(int(l.Age())+delay, ospf6MaxLSAAge)))
	return b
}

func (l *lsa6) header() []byte { return l.wire(0)[:20] }

func parseLSA6Header(b []byte) (*lsa6, error) {
	if len(b) < 20 {
		return nil, errors.New("short lsa header")
	}
	return &lsa6{
		lsa6Key: lsa6Key{Type: binary.BigEndian.Uint16(b[2:4]), ID: binary.BigEndian.Uint32(b[4:8]), Adv: binary.BigEndian.Uint32(b[8:12])},
		Seq:     int32(binary.BigEndian.Uint32(b[12:16])), Checksum: binary.BigEndian.Uint16(b[16:18]),
		baseAge: min(binary.BigEndian.Uint16(b[0:2]), ospf6MaxLSAAge), at: time.Now(),
	}, nil
}

func parseLSA6(b []byte) (_ *lsa6, _ int, err error) {
	defer recoverInput("ospfv3 lsa", &err)
	l, err := parseLSA6Header(b)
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

func (l *lsa6) checksumOK() bool { return fletcherValid(l.raw[2:]) }

func buildLSA6(k lsa6Key, seq int32, body []byte) *lsa6 {
	b := make([]byte, 20, 20+len(body))
	binary.BigEndian.PutUint16(b[2:], k.Type)
	binary.BigEndian.PutUint32(b[4:], k.ID)
	binary.BigEndian.PutUint32(b[8:], k.Adv)
	binary.BigEndian.PutUint32(b[12:], uint32(seq))
	b = append(b, body...)
	binary.BigEndian.PutUint16(b[18:], uint16(len(b)))
	cs := fletcherChecksum(b[2:], 14)
	binary.BigEndian.PutUint16(b[16:], cs)
	return &lsa6{lsa6Key: k, Seq: seq, Checksum: cs, at: time.Now(), raw: b}
}

func lsa6Compare(a, b *lsa6) int {
	switch {
	case a.Seq != b.Seq:
		if a.Seq > b.Seq {
			return 1
		}
		return -1
	case a.Checksum != b.Checksum:
		if a.Checksum > b.Checksum {
			return 1
		}
		return -1
	}
	aa, ba := a.Age(), b.Age()
	switch {
	case aa == ospf6MaxLSAAge && ba != ospf6MaxLSAAge:
		return 1
	case ba == ospf6MaxLSAAge && aa != ospf6MaxLSAAge:
		return -1
	case int(aa)-int(ba) > maxAgeDiff:
		return -1
	case int(ba)-int(aa) > maxAgeDiff:
		return 1
	}
	return 0
}

// lsa6Scope returns the flooding scope bits of an LSA type.
func lsa6Scope(t uint16) uint16 { return t & lsa6ScopeMask }

// ---- prefixes (A.4.1)

type pfx6 struct {
	Prefix netip.Prefix
	Opts   uint8
	Metric uint16 // intra-area prefixes and inter-area: metric field
}

// appendPrefix6 encodes PrefixLength, PrefixOptions, a 16-bit field and the
// address prefix padded to 32-bit words.
func appendPrefix6(b []byte, p netip.Prefix, opts uint8, field uint16) []byte {
	b = append(b, byte(p.Bits()), opts)
	b = binary.BigEndian.AppendUint16(b, field)
	a := afAddr16(p.Masked().Addr()) // ospf6_af.go
	return append(b, a[:(p.Bits()+31)/32*4]...)
}

func parsePrefix6(b []byte) (pfx6, int, bool) {
	if len(b) < 4 {
		return pfx6{}, 0, false
	}
	bits := int(b[0])
	n := (bits + 31) / 32 * 4
	if bits > 128 || len(b) < 4+n {
		return pfx6{}, 0, false
	}
	var a [16]byte
	copy(a[:], b[4:4+n])
	return pfx6{Prefix: netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked(), Opts: b[1], Metric: binary.BigEndian.Uint16(b[2:])}, 4 + n, true
}

// ---- router LSA

const (
	link6P2P     = 1
	link6Transit = 2
	link6Virtual = 4
)

type router6Link struct {
	Type        uint8
	Metric      uint16
	IfaceID     uint32
	NbrIfaceID  uint32
	NbrRouterID uint32
}

func encodeRouter6LSA(flags uint8, opts uint32, links []router6Link) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(flags)<<24|opts&0xffffff)
	for _, l := range links {
		b = append(b, l.Type, 0)
		b = binary.BigEndian.AppendUint16(b, l.Metric)
		b = binary.BigEndian.AppendUint32(b, l.IfaceID)
		b = binary.BigEndian.AppendUint32(b, l.NbrIfaceID)
		b = binary.BigEndian.AppendUint32(b, l.NbrRouterID)
	}
	return b
}

func decodeRouter6LSA(b []byte) (flags uint8, opts uint32, links []router6Link) {
	defer recoverInput("ospfv3 router lsa", nil)
	if len(b) < 4 {
		return
	}
	w := binary.BigEndian.Uint32(b)
	flags, opts = uint8(w>>24), w&0xffffff
	for x := b[4:]; len(x) >= 16; x = x[16:] {
		links = append(links, router6Link{Type: x[0], Metric: binary.BigEndian.Uint16(x[2:]), IfaceID: binary.BigEndian.Uint32(x[4:]),
			NbrIfaceID: binary.BigEndian.Uint32(x[8:]), NbrRouterID: binary.BigEndian.Uint32(x[12:])})
	}
	return
}

func encodeNetwork6LSA(opts uint32, routers []uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, opts&0xffffff)
	for _, r := range routers {
		b = binary.BigEndian.AppendUint32(b, r)
	}
	return b
}

func decodeNetwork6LSA(b []byte) (routers []uint32) {
	defer recoverInput("ospfv3 network lsa", nil)
	if len(b) < 4 {
		return
	}
	for x := b[4:]; len(x) >= 4; x = x[4:] {
		routers = append(routers, binary.BigEndian.Uint32(x))
	}
	return
}

// ---- link LSA: link-local address and the prefixes on the link

func encodeLink6LSA(prio uint8, opts uint32, ll netip.Addr, prefixes []netip.Prefix) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(prio)<<24|opts&0xffffff)
	a := afAddr16(ll)
	b = append(b, a[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(prefixes)))
	for _, p := range prefixes {
		b = appendPrefix6(b, p, 0, 0)
	}
	return b
}

func decodeLink6LSA(b []byte) (ll netip.Addr, prefixes []pfx6) {
	defer recoverInput("ospfv3 link lsa", nil)
	if len(b) < 24 {
		return
	}
	var a [16]byte
	copy(a[:], b[4:20])
	n := int(binary.BigEndian.Uint32(b[20:]))
	x := b[24:]
	for i := 0; i < n; i++ {
		p, used, ok := parsePrefix6(x)
		if !ok {
			break
		}
		prefixes = append(prefixes, p)
		x = x[used:]
	}
	return netip.AddrFrom16(a), prefixes
}

// ---- intra-area-prefix LSA

func encodeIntraPfx6LSA(refType uint16, refID, refAdv uint32, prefixes []pfx6) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(prefixes)))
	b = binary.BigEndian.AppendUint16(b, refType)
	b = binary.BigEndian.AppendUint32(b, refID)
	b = binary.BigEndian.AppendUint32(b, refAdv)
	for _, p := range prefixes {
		b = appendPrefix6(b, p.Prefix, p.Opts, p.Metric)
	}
	return b
}

func decodeIntraPfx6LSA(b []byte) (refType uint16, refID, refAdv uint32, prefixes []pfx6) {
	defer recoverInput("ospfv3 intra-prefix lsa", nil)
	if len(b) < 12 {
		return
	}
	n := int(binary.BigEndian.Uint16(b))
	refType, refID, refAdv = binary.BigEndian.Uint16(b[2:]), binary.BigEndian.Uint32(b[4:]), binary.BigEndian.Uint32(b[8:])
	x := b[12:]
	for i := 0; i < n; i++ {
		p, used, ok := parsePrefix6(x)
		if !ok {
			break
		}
		prefixes = append(prefixes, p)
		x = x[used:]
	}
	return
}

// ---- inter-area-prefix and AS-external LSAs

func encodeInterPfx6LSA(metric uint32, p netip.Prefix) []byte {
	b := binary.BigEndian.AppendUint32(nil, metric&0xffffff)
	return appendPrefix6(b, p, 0, 0)
}

func decodeInterPfx6LSA(b []byte) (metric uint32, p netip.Prefix, ok bool) {
	defer recoverInput("ospfv3 inter-prefix lsa", nil)
	if len(b) < 4 {
		return
	}
	pf, _, ok := parsePrefix6(b[4:])
	return binary.BigEndian.Uint32(b) & 0xffffff, pf.Prefix, ok
}

func encodeInterRtr6LSA(opts uint32, metric, rid uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, opts&0xffffff)
	b = binary.BigEndian.AppendUint32(b, metric&0xffffff)
	return binary.BigEndian.AppendUint32(b, rid)
}

func decodeInterRtr6LSA(b []byte) (metric, rid uint32, ok bool) {
	defer recoverInput("ospfv3 inter-router lsa", nil)
	if len(b) < 12 {
		return
	}
	return binary.BigEndian.Uint32(b[4:]) & 0xffffff, binary.BigEndian.Uint32(b[8:]), true
}

// external flags
const (
	pfxOptP = 0x08 // propagate: translate this NSSA prefix into an AS-external LSA
	ext6E   = 0x04 // metric type 2
	ext6F   = 0x02 // forwarding address present
	ext6T   = 0x01 // route tag present
)

func encodeExternal6LSA(p netip.Prefix, metric uint32, e2 bool, fwd netip.Addr) []byte {
	flags := uint32(0)
	if e2 {
		flags |= ext6E
	}
	if fwd.IsValid() {
		flags |= ext6F
	}
	b := binary.BigEndian.AppendUint32(nil, flags<<24|metric&0xffffff)
	b = appendPrefix6(b, p, 0, 0)
	if fwd.IsValid() {
		a := afAddr16(fwd)
		b = append(b, a[:]...)
	}
	return b
}

// encodeNSSA6LSA is an NSSA-LSA (type 7): the AS-external body, with the P-bit of the
// prefix options set when the translator may turn it into an AS-external LSA.
func encodeNSSA6LSA(p netip.Prefix, metric uint32, e2 bool, fwd netip.Addr, propagate bool) []byte {
	b := encodeExternal6LSA(p, metric, e2, fwd)
	if propagate {
		b[5] |= pfxOptP
	}
	return b
}

// nssa6Propagate reports the P-bit of an NSSA-LSA body.
func nssa6Propagate(b []byte) bool { return len(b) > 5 && b[5]&pfxOptP != 0 }

func decodeExternal6LSA(b []byte) (p netip.Prefix, metric uint32, e2 bool, fwd netip.Addr, ok bool) {
	defer recoverInput("ospfv3 external lsa", nil)
	if len(b) < 4 {
		return
	}
	w := binary.BigEndian.Uint32(b)
	flags := w >> 24
	pf, used, ok := parsePrefix6(b[4:])
	if !ok {
		return
	}
	if flags&ext6F != 0 && len(b) >= 4+used+16 {
		var a [16]byte
		copy(a[:], b[4+used:])
		fwd = netip.AddrFrom16(a)
	}
	return pf.Prefix, w & 0xffffff, flags&ext6E != 0, fwd, true
}
