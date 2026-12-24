package main

// LISP control messages (RFC 9301) and the address formats they carry (RFC 8060).
//
// Everything here reads what anybody can send to UDP port 4342. The decoder never
// allocates more than the message's own size asks for, keeps addresses it does not know
// as text (a locator behind a NAT, a geo coordinate), and says which records it could not
// use instead of refusing the whole message.

import (
	"cmp"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/netip"
)

const (
	lispDataPort    = 4341
	lispControlPort = 4342

	lispMapRequest   = 1
	lispMapReply     = 2
	lispMapRegister  = 3
	lispMapNotify    = 4
	lispMapNotifyAck = 5
	lispECM          = 8

	lispAFI4   = 1
	lispAFI6   = 2
	afiLCAF    = 16387
	lcafList   = 1
	lcafIID    = 2
	lcafNested = 2 // how deep addresses inside addresses are followed

	lispMaxIID = 1<<24 - 1

	// actions of a record without locators
	lispActNone       = 0
	lispActNative     = 1
	lispActRequest    = 2
	lispActDrop       = 3
	lispActDropPolicy = 4
	lispActDropAuth   = 5

	// authentication algorithms
	lispAlgNone   = 0
	lispAlgSHA1   = 1
	lispAlgSHA256 = 2
	lispAlgHKDF   = 3

	lispTTLRemove = 0xfffffffe // locally: a TTL of 0, "remove at once" (the wire has 0)
)

var errLISPShort = errors.New("message too short")

// lispEID is an endpoint prefix in an instance.
type lispEID struct {
	IID    uint32
	Prefix netip.Prefix
}

func (e lispEID) String() string {
	if e.IID == 0 {
		return e.Prefix.String()
	}
	return fmt.Sprintf("[%d] %s", e.IID, e.Prefix)
}

func (e lispEID) covers(o lispEID) bool {
	return e.IID == o.IID && e.Prefix.Addr().Is4() == o.Prefix.Addr().Is4() && e.Prefix.Bits() <= o.Prefix.Bits() && e.Prefix.Contains(o.Prefix.Addr())
}

func lispHost(iid uint32, a netip.Addr) lispEID {
	return lispEID{iid, netip.PrefixFrom(a, a.BitLen())}
}

type lispLocator struct {
	Priority  uint8
	Weight    uint8
	MPriority uint8
	MWeight   uint8
	Local     bool // the sender's own
	Probed    bool // the one that was probed
	Reach     bool
	Addr      netip.Addr // invalid: Other says what it was
	Other     string
}

// lispRecord maps an EID prefix to locators, or to an action when it has none.
type lispRecord struct {
	TTL      uint32 // minutes
	Act      uint8
	Auth     bool
	Version  uint16
	EID      lispEID
	Other    string // an EID of a kind we do not handle; EID is not set
	Locators []lispLocator
}

type lispMapReq struct {
	Auth, MapData, Probe, SMR, Proxy, Invoked, LocalXTR, NoReply bool

	Nonce     uint64
	Source    lispEID // Prefix is invalid when the sender gave none
	ITRs      []netip.Addr
	EIDs      []lispEID
	SourceIID bool // the source EID had an instance ID
}

type lispReply struct {
	Probe, EchoNonce, Sec bool
	Nonce                 uint64
	Records               []lispRecord
}

// lispRegister is a Map-Register, a Map-Notify or a Map-Notify-Ack.
type lispRegister struct {
	Type       uint8
	ProxyReply bool // P, Map-Register only
	Sec        bool
	UseTTL     bool // T: the registration lasts as long as its records say
	Merge      bool // a
	WantNotify bool // M
	Nonce      uint64
	KeyID, Alg uint8
	HasID      bool // xTR-ID and site ID follow the records
	XTRID      [16]byte
	SiteID     uint64
	Records    []lispRecord

	raw     []byte // as received, for the authentication
	authLen int
	records int // offset of the end of the last record
}

// ---------------------------------------------------------------- reading

type lispReader struct {
	b   []byte
	off int
	err error
}

func (r *lispReader) take(n int) []byte {
	if r.err != nil || n < 0 || len(r.b)-r.off < n {
		r.err = errLISPShort
		return make([]byte, max(n, 0)&0xffff)
	}
	p := r.b[r.off : r.off+n]
	r.off += n
	return p
}

func (r *lispReader) u8() uint8   { return r.take(1)[0] }
func (r *lispReader) u16() uint16 { return binary.BigEndian.Uint16(r.take(2)) }
func (r *lispReader) u32() uint32 { return binary.BigEndian.Uint32(r.take(4)) }
func (r *lispReader) u64() uint64 { return binary.BigEndian.Uint64(r.take(8)) }

// lispAddr is an address of any of the formats of RFC 8060.
type lispAddr struct {
	iid    uint32
	hasIID bool
	addr   netip.Addr
	other  string // what it is when it is not an IP address; "" with no address: AFI 0
}

// address reads an AFI and its address. Formats that are not understood are skipped by
// their length; an AFI without a known length ends the message.
func (r *lispReader) address(depth int) (a lispAddr) {
	afi := r.u16()
	if r.err != nil {
		return a
	}
	switch afi {
	case 0:
	case lispAFI4:
		a.addr = netip.AddrFrom4([4]byte(r.take(4)))
	case lispAFI6:
		a.addr = netip.AddrFrom16([16]byte(r.take(16)))
		if a.addr.Is4In6() {
			a.addr, a.other = netip.Addr{}, "IPv4-mapped address"
		}
	case 17: // a distinguished name: text that ends with a zero octet
		n := 0
		for r.u8() != 0 && r.err == nil {
			n++
		}
		a.other = "name"
	case 16389:
		a.other = fmt.Sprintf("MAC %x", r.take(6))
	case afiLCAF:
		h := r.take(6) // reserved, flags, type, reserved or mask length, length
		body := r.take(int(binary.BigEndian.Uint16(h[4:])))
		if r.err != nil {
			return a
		}
		a.other = fmt.Sprintf("LCAF type %d", h[2])
		if depth >= lcafNested {
			return a
		}
		in := &lispReader{b: body}
		switch h[2] {
		case lcafIID:
			iid := in.u32()
			sub := in.address(depth + 1)
			if in.err == nil && !sub.hasIID && iid <= lispMaxIID {
				sub.iid, sub.hasIID = iid, true
				return sub
			}
		case lcafList: // the first IP address counts, a name with it is only a label
			for in.off < len(in.b) && in.err == nil {
				if sub := in.address(depth + 1); in.err == nil && sub.addr.IsValid() && !sub.hasIID {
					return sub
				}
			}
		}
	default:
		r.err = fmt.Errorf("address family %d", afi)
	}
	return a
}

// eid reads an address as an EID prefix; other says why it is not one we handle.
func (r *lispReader) eid(bits int) (e lispEID, other string) {
	a := r.address(0)
	switch {
	case r.err != nil:
	case !a.addr.IsValid():
		if other = a.other; other == "" {
			other = "no address"
		}
	case bits > a.addr.BitLen():
		r.err = fmt.Errorf("prefix length %d", bits)
	default:
		e = lispEID{a.iid, netip.PrefixFrom(a.addr, bits).Masked()}
	}
	return e, other
}

func (r *lispReader) record() (rec lispRecord) {
	rec.TTL = r.u32()
	n, bits, act := int(r.u8()), int(r.u8()), r.u16()
	rec.Act, rec.Auth = uint8(act>>13), act&(1<<12) != 0
	rec.Version = r.u16() & 0xfff
	rec.EID, rec.Other = r.eid(bits)
	for i := 0; i < n && r.err == nil; i++ {
		h := r.take(4)
		fl := r.u16()
		l := lispLocator{Priority: h[0], Weight: h[1], MPriority: h[2], MWeight: h[3], Local: fl&4 != 0, Probed: fl&2 != 0, Reach: fl&1 != 0}
		a := r.address(0)
		l.Addr, l.Other = a.addr, a.other
		if r.err == nil {
			rec.Locators = append(rec.Locators, l)
		}
	}
	return rec
}

func (r *lispReader) recordList(n int) (recs []lispRecord) {
	for i := 0; i < n && r.err == nil; i++ {
		if rec := r.record(); r.err == nil {
			recs = append(recs, rec)
		}
	}
	return recs
}

func parseLISPMapRequest(b []byte) (m *lispMapReq, err error) {
	defer recoverInput("lisp map-request", &err)
	r := &lispReader{b: b}
	w := r.u32()
	if r.err == nil && w>>28 != lispMapRequest {
		return nil, fmt.Errorf("message type %d", w>>28)
	}
	bit := func(n int) bool { return w&(1<<(31-n)) != 0 }
	m = &lispMapReq{Auth: bit(4), MapData: bit(5), Probe: bit(6), SMR: bit(7), Proxy: bit(8), Invoked: bit(9), LocalXTR: bit(17), NoReply: bit(18)}
	itrs, n := int(w>>8&0x1f)+1, int(w&0xff)
	m.Nonce = r.u64()
	src := r.address(0)
	if src.addr.IsValid() {
		m.Source, m.SourceIID = lispHost(src.iid, src.addr), src.hasIID
	}
	for i := 0; i < itrs && r.err == nil; i++ {
		if a := r.address(0); a.addr.IsValid() {
			m.ITRs = append(m.ITRs, a.addr)
		}
	}
	for i := 0; i < n && r.err == nil; i++ {
		h := r.take(2)
		if e, other := r.eid(int(h[1])); r.err == nil && other == "" {
			m.EIDs = append(m.EIDs, e)
		}
	}
	// a Map-Reply record may follow with the M bit; nothing in it can be trusted, so it
	// is not read
	return m, r.err
}

func parseLISPMapReply(b []byte) (m *lispReply, err error) {
	defer recoverInput("lisp map-reply", &err)
	r := &lispReader{b: b}
	w := r.u32()
	if r.err == nil && w>>28 != lispMapReply {
		return nil, fmt.Errorf("message type %d", w>>28)
	}
	m = &lispReply{Probe: w&(1<<27) != 0, EchoNonce: w&(1<<26) != 0, Sec: w&(1<<25) != 0, Nonce: r.u64()}
	m.Records = r.recordList(int(w & 0xff))
	return m, r.err
}

// parseLISPRegister reads a Map-Register, Map-Notify or Map-Notify-Ack. Nothing in it
// means anything before check has accepted its authentication.
func parseLISPRegister(b []byte) (m *lispRegister, err error) {
	defer recoverInput("lisp map-register", &err)
	r := &lispReader{b: b}
	w := r.u32()
	m = &lispRegister{Type: uint8(w >> 28), raw: b}
	hasID := false
	switch m.Type {
	case lispMapRegister:
		m.ProxyReply, m.Sec, hasID = w&(1<<27) != 0, w&(1<<26) != 0, w&(1<<25) != 0
		m.UseTTL, m.Merge, m.WantNotify = w&(1<<11) != 0, w&(1<<10) != 0, w&(1<<8) != 0
	case lispMapNotify, lispMapNotifyAck:
	default:
		return nil, fmt.Errorf("message type %d", m.Type)
	}
	m.Nonce = r.u64()
	m.KeyID, m.Alg, m.authLen = r.u8(), r.u8(), int(r.u16())
	r.take(m.authLen)
	m.Records = r.recordList(int(w & 0xff))
	if m.records = r.off; hasID && r.err == nil {
		m.HasID = true
		copy(m.XTRID[:], r.take(16))
		m.SiteID = r.u64()
	}
	return m, r.err
}

// ---------------------------------------------------------------- authentication

const lispAuthOffset = 16

func lispHash(alg uint8) (h func() hash.Hash, short int) {
	switch alg {
	case lispAlgSHA1:
		return sha1.New, 12
	case lispAlgSHA256, lispAlgHKDF:
		return sha256.New, 16
	}
	return nil, 0
}

// lispMAC computes the code of a message whose authentication field is authLen octets.
func lispMAC(msg []byte, authLen int, alg uint8, key string) []byte {
	h, _ := lispHash(alg)
	if h == nil || len(msg) < lispAuthOffset+authLen {
		return nil
	}
	k := []byte(key)
	if alg == lispAlgHKDF {
		salt := map[uint8]string{lispMapRegister: "Map-Register Authentication", lispMapNotify: "Map-Notify Authentication",
			lispMapNotifyAck: "Map-Notify-Ack Authentication"}[msg[0]>>4]
		var err error
		if k, err = hkdf.Key(sha256.New, append(append([]byte{}, msg[4:12]...), k...), []byte(salt), "", sha256.Size); err != nil {
			return nil
		}
	}
	m := hmac.New(h, k)
	m.Write(msg[:lispAuthOffset])
	m.Write(make([]byte, authLen))
	m.Write(msg[lispAuthOffset+authLen:])
	return m.Sum(nil)
}

// check tells whether the message was made with the key. The RFC truncates the codes to
// 96 and 128 bits; most implementations send the whole digest, so both lengths, and only
// these, are good. withID says that the code covers the xTR-ID too: RFC 9301 ends it at
// the last record, implementations do not.
func (m *lispRegister) check(key string) (ok, withID bool) {
	h, short := lispHash(m.Alg)
	if h == nil || key == "" || m.authLen != short && m.authLen != h().Size() || len(m.raw) < lispAuthOffset+m.authLen {
		return false, false
	}
	got := m.raw[lispAuthOffset : lispAuthOffset+m.authLen]
	same := func(msg []byte) bool {
		want := lispMAC(msg, m.authLen, m.Alg, key)
		return want != nil && hmac.Equal(got, want[:m.authLen])
	}
	if same(m.raw) {
		return true, true
	}
	return m.records < len(m.raw) && same(m.raw[:m.records]), false
}

// ---------------------------------------------------------------- writing

func appendLISPAddr(b []byte, a netip.Addr) []byte {
	switch {
	case a.Is4():
		return append(binary.BigEndian.AppendUint16(b, lispAFI4), a.AsSlice()...)
	case a.Is6():
		return append(binary.BigEndian.AppendUint16(b, lispAFI6), a.AsSlice()...)
	}
	return append(b, 0, 0)
}

// appendLISPEID writes the address of an EID, in instance-ID format where it has one.
func appendLISPEID(b []byte, iid uint32, a netip.Addr) []byte {
	if iid == 0 || !a.IsValid() {
		return appendLISPAddr(b, a)
	}
	b = binary.BigEndian.AppendUint16(b, afiLCAF)
	b = append(b, 0, 0, lcafIID, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(4+2+a.BitLen()/8))
	b = binary.BigEndian.AppendUint32(b, iid)
	return appendLISPAddr(b, a)
}

func (rec *lispRecord) append(b []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, rec.TTL)
	act := uint16(rec.Act) << 13
	if rec.Auth {
		act |= 1 << 12
	}
	b = append(b, byte(len(rec.Locators)), byte(rec.EID.Prefix.Bits()))
	b = binary.BigEndian.AppendUint16(b, act)
	b = binary.BigEndian.AppendUint16(b, rec.Version&0xfff)
	b = appendLISPEID(b, rec.EID.IID, rec.EID.Prefix.Addr())
	for _, l := range rec.Locators {
		var fl uint16
		for i, on := range []bool{l.Reach, l.Probed, l.Local} {
			if on {
				fl |= 1 << i
			}
		}
		b = append(b, l.Priority, l.Weight, l.MPriority, l.MWeight)
		b = appendLISPAddr(binary.BigEndian.AppendUint16(b, fl), l.Addr)
	}
	return b
}

func (m *lispMapReq) encode() []byte {
	w := uint32(lispMapRequest)<<28 | uint32(max(len(m.ITRs), 1)-1)&0x1f<<8 | uint32(len(m.EIDs))&0xff
	for n, on := range map[int]bool{4: m.Auth, 6: m.Probe, 7: m.SMR, 8: m.Proxy, 9: m.Invoked, 17: m.LocalXTR, 18: m.NoReply} {
		if on {
			w |= 1 << (31 - n)
		}
	}
	b := binary.BigEndian.AppendUint32(nil, w)
	b = binary.BigEndian.AppendUint64(b, m.Nonce)
	var src netip.Addr
	if m.Source.Prefix.IsValid() {
		src = m.Source.Prefix.Addr()
	}
	b = appendLISPEID(b, m.Source.IID, src)
	for _, a := range m.ITRs {
		b = appendLISPAddr(b, a)
	}
	if len(m.ITRs) == 0 {
		b = append(b, 0, 0)
	}
	for _, e := range m.EIDs {
		b = appendLISPEID(append(b, 0, byte(e.Prefix.Bits())), e.IID, e.Prefix.Addr())
	}
	return b
}

func (m *lispReply) encode() []byte {
	w := uint32(lispMapReply)<<28 | uint32(len(m.Records))&0xff
	if m.Probe {
		w |= 1 << 27
	}
	b := binary.BigEndian.AppendUint32(nil, w)
	b = binary.BigEndian.AppendUint64(b, m.Nonce)
	for i := range m.Records {
		b = m.Records[i].append(b)
	}
	return b
}

// encode signs the message with the key. full sends the whole digest instead of the
// truncated code of the RFC.
func (m *lispRegister) encode(key string, full bool) []byte {
	w := uint32(m.Type)<<28 | uint32(len(m.Records))&0xff
	if m.Type == lispMapRegister {
		for n, on := range map[int]bool{4: m.ProxyReply, 6: m.HasID, 20: m.UseTTL, 21: m.Merge, 23: m.WantNotify} {
			if on {
				w |= 1 << (31 - n)
			}
		}
	}
	b := binary.BigEndian.AppendUint32(nil, w)
	b = binary.BigEndian.AppendUint64(b, m.Nonce)
	h, n := lispHash(m.Alg)
	if h != nil && full {
		n = h().Size()
	}
	b = binary.BigEndian.AppendUint16(append(b, m.KeyID, m.Alg), uint16(n))
	b = append(b, make([]byte, n)...)
	for i := range m.Records {
		b = m.Records[i].append(b)
	}
	if m.Type == lispMapRegister && m.HasID {
		b = binary.BigEndian.AppendUint64(append(b, m.XTRID[:]...), m.SiteID)
	}
	copy(b[lispAuthOffset:lispAuthOffset+n], lispMAC(b, n, m.Alg, key))
	return b
}

// ---------------------------------------------------------------- encapsulated messages

// lispEncap is an Encapsulated Control Message.
type lispEncap struct {
	Sec, DDT bool
	Src, Dst netip.AddrPort // of the inner headers
	Hops     uint8          // the inner TTL; 0: 64
	Payload  []byte
}

func parseLISPEncap(b []byte) (m *lispEncap, err error) {
	defer recoverInput("lisp encapsulated control message", &err)
	r := &lispReader{b: b}
	w := r.u32()
	if r.err == nil && w>>28 != lispECM {
		return nil, fmt.Errorf("message type %d", w>>28)
	}
	m = &lispEncap{Sec: w&(1<<27) != 0, DDT: w&(1<<26) != 0}
	if m.Sec { // authentication data of LISP-SEC (RFC 9303) stands before the inner header
		return m, errors.New("LISP-SEC is not supported")
	}
	first := r.take(1)[0]
	var src, dst netip.Addr
	var proto byte
	var n int
	switch first >> 4 {
	case 4:
		h := r.take(19)
		hl := int(first&0xf) * 4
		if hl < 20 {
			return nil, errors.New("inner header length")
		}
		r.take(hl - 20)
		if binary.BigEndian.Uint16(h[5:])&0x3fff != 0 {
			return nil, errors.New("inner packet is a fragment")
		}
		n, proto, m.Hops = int(binary.BigEndian.Uint16(h[1:]))-hl, h[8], h[7]
		src, dst = netip.AddrFrom4([4]byte(h[11:15])), netip.AddrFrom4([4]byte(h[15:19]))
	case 6:
		h := r.take(39)
		n, proto, m.Hops = int(binary.BigEndian.Uint16(h[3:])), h[5], h[6]
		src, dst = netip.AddrFrom16([16]byte(h[7:23])), netip.AddrFrom16([16]byte(h[23:39]))
	default:
		return nil, errors.New("inner packet is not IP")
	}
	if r.err == nil && proto != 17 {
		return nil, fmt.Errorf("inner protocol %d", proto)
	}
	seg := r.take(n)
	if r.err != nil || len(seg) < 8 {
		return nil, errLISPShort
	}
	ul := int(binary.BigEndian.Uint16(seg[4:]))
	if ul < 8 || ul > len(seg) {
		return nil, errors.New("inner UDP length")
	}
	if ck := binary.BigEndian.Uint16(seg[6:]); ck != 0 && udpSum(src, dst, seg[:ul]) != 0 {
		return nil, errors.New("inner UDP checksum")
	}
	m.Src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(seg))
	m.Dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(seg[2:]))
	m.Payload = seg[8:ul]
	return m, nil
}

// udpSum is the checksum of a UDP datagram with its pseudo header: 0 when a datagram
// with its checksum in place is good.
func udpSum(src, dst netip.Addr, seg []byte) uint16 {
	p := append(append([]byte{}, src.AsSlice()...), dst.AsSlice()...)
	p = append(p, 0, 17)
	p = binary.BigEndian.AppendUint16(p, uint16(len(seg)))
	return inetChecksum(append(p, seg...))
}

// encode writes the message with inner IP and UDP headers. Src and Dst are of one family.
func (m *lispEncap) encode() []byte {
	b := []byte{lispECM << 4, 0, 0, 0}
	if m.DDT {
		b[0] |= 4
	}
	seg := binary.BigEndian.AppendUint16(nil, m.Src.Port())
	seg = binary.BigEndian.AppendUint16(seg, m.Dst.Port())
	seg = binary.BigEndian.AppendUint16(seg, uint16(8+len(m.Payload)))
	seg = append(append(seg, 0, 0), m.Payload...)
	src, dst := m.Src.Addr(), m.Dst.Addr()
	hops := cmp.Or(m.Hops, 64)
	ck := udpSum(src, dst, seg)
	if ck == 0 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(seg[6:], ck)
	if src.Is4() {
		h := []byte{0x45, 0, 0, 0, 0, 0, 0x40, 0, hops, 17, 0, 0}
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(seg)))
		h = append(append(h, src.AsSlice()...), dst.AsSlice()...)
		binary.BigEndian.PutUint16(h[10:], inetChecksum(h))
		b = append(b, h...)
	} else {
		h := []byte{0x60, 0, 0, 0, 0, 0, 17, hops}
		binary.BigEndian.PutUint16(h[4:], uint16(len(seg)))
		b = append(append(append(b, h...), src.AsSlice()...), dst.AsSlice()...)
	}
	return append(b, seg...)
}
