package main

// Connection tracking synchronisation: the wire format between the two routers
// of an HA pair (ctsync.go runs it), and the ctnetlink messages that put a
// synchronised connection into the kernel table. Portable, so it is tested
// everywhere; the sockets are in ctsync_linux.go.
//
// A sync message is one UDP datagram:
//
//	magic "BRCS" | version 1 | type | flags | 0 | node | seq | arg | time | body | HMAC-SHA256
//
// node is a random number each router picks when the engine starts, seq counts
// the data messages a node sends (updates, destroys and bulk markers), arg is the
// bulk generation of bulk markers, time is the sender's clock in Unix seconds,
// and the HMAC (key: "conntrack sync key") covers everything before it. A hello
// carries the last data seq sent, so the receiver notices a loss at the tail too.
//
// The body of an update or destroy is a count (2 bytes) followed by entries, each
// with its own length so that a later version can append fields:
//
//	len(2) family(1) proto(1) status(4) timeout(4) mark(4) zone(2) reply-zone(2)
//	tcp-state(1) wscale-orig(1) wscale-reply(1) flags-orig(1) flags-reply(1)
//	original tuple, reply tuple: src dst (4 or 16 bytes each) sport(2) dport(2)
//	icmp-id(2) icmp-type(1) icmp-code(1)

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	ctsMagic   = "BRCS"
	ctsVersion = 1
	ctsHdrLen  = 24
	ctsMACLen  = sha256.Size
	ctsMaxMsg  = 1400 // UDP payload: one frame on any link with a 1500 MTU

	ctsUpdate    = 1 // body: entries the sender added or changed
	ctsDestroy   = 2 // body: entries the sender's kernel deleted
	ctsBulkReq   = 3 // send me your whole table
	ctsBulkBegin = 4 // arg: generation; the updates until the end are the whole table
	ctsBulkEnd   = 5 // arg: generation; drop what the bulk did not contain
	ctsHello     = 6 // seq: the last data seq sent; flags: the sender's state

	ctsFlagMaster = 1 // the sender's sync group is master
	ctsFlagBulk   = 2 // an update that is part of a bulk transfer

	ctsNoTCPState = 0xff

	// ctnetlink attributes the sync adds to ct_msg.go's
	ctMsgNew           = 1<<8 | 0 // IPCTNL_MSG_CT_NEW
	ctaNATSrc          = 6
	ctaNATDst          = 13
	ctaMarkMask        = 21
	ctaNATV4MinIP      = 1
	ctaNATV4MaxIP      = 2
	ctaNATProto        = 3
	ctaNATV6MinIP      = 4
	ctaNATV6MaxIP      = 5
	ctaProtoNATPortMin = 1
	ctaProtoNATPortMax = 2
	ctaProtoinfoWSOrig = 2
	ctaProtoinfoWSRepl = 3
	ctaProtoinfoFlOrig = 4
	ctaProtoinfoFlRepl = 5
	ctTCPFlagBeLiberal = 0x08 // IP_CT_TCP_FLAG_BE_LIBERAL: no window checks for this connection
	ipsExpected        = 1 << 0
	ipsConfirmed       = 1 << 3
	ipsDying           = 1 << 9
	ipsTemplate        = 1 << 11
	ipsUntracked       = 1 << 12
)

// ctsTuple is one direction of a synchronised connection. Unlike CTTuple it is
// comparable, so entries can key a map.
type ctsTuple struct {
	Src, Dst     netip.Addr
	SPort, DPort uint16
	ICMPID       uint16
	ICMPType     uint8
	ICMPCode     uint8
}

// ctsEntry is a connection as the routers exchange it.
type ctsEntry struct {
	Family    uint8 // 4 or 6
	Proto     uint8
	Orig      ctsTuple
	Reply     ctsTuple
	Status    uint32
	Timeout   uint32 // seconds left when the sender saw it
	Mark      uint32
	Zone      uint16 // of the original direction
	ReplyZone uint16 // of the reply direction
	TCPState  uint8  // ctsNoTCPState for other protocols
	WScale    [2]uint8
	TCPFlags  [2]uint8
}

// ctsKey identifies a connection: the kernel's key is the original tuple in its zone.
type ctsKey struct {
	Family, Proto uint8
	Orig          ctsTuple
	Zone          uint16
}

func (e *ctsEntry) key() ctsKey {
	return ctsKey{Family: e.Family, Proto: e.Proto, Orig: e.Orig, Zone: e.Zone}
}

func (e *ctsEntry) icmp() bool { return e.Proto == 1 || e.Proto == 58 }

// ctsFromCT converts a parsed conntrack entry; tcp is its TCP protoinfo
// (ctTCPInfo), if any.
func ctsFromCT(c *CTEntry, tcp ctsTCPInfo) ctsEntry {
	e := ctsEntry{Family: 4, Proto: uint8(c.ProtoNum), Status: c.Status, Timeout: c.Timeout, Mark: c.Mark,
		Zone: c.Zone, ReplyZone: c.ReplyZone, TCPState: ctsNoTCPState}
	if c.Family == "ipv6" {
		e.Family = 6
	}
	t := func(x CTTuple) ctsTuple {
		o := ctsTuple{Src: x.Src, Dst: x.Dst, SPort: x.SPort, DPort: x.DPort, ICMPID: x.ICMPID}
		if x.ICMPType != nil {
			o.ICMPType = *x.ICMPType
		}
		if x.ICMPCode != nil {
			o.ICMPCode = *x.ICMPCode
		}
		return o
	}
	e.Orig, e.Reply = t(c.Original), t(c.Reply)
	if tcp.ok {
		e.TCPState, e.WScale, e.TCPFlags = tcp.state, tcp.wscale, tcp.flags
	}
	return e
}

// ctTuple converts back for the CTTuple encoder and the show commands.
func (e *ctsEntry) ctTuple(t ctsTuple) CTTuple {
	o := CTTuple{Src: t.Src, Dst: t.Dst, SPort: t.SPort, DPort: t.DPort}
	if e.icmp() {
		ty, co := t.ICMPType, t.ICMPCode
		o.SPort, o.DPort, o.ICMPID, o.ICMPType, o.ICMPCode = 0, 0, t.ICMPID, &ty, &co
	}
	return o
}

// ctEntry is the entry as "show conntrack" shows connections.
func (e *ctsEntry) ctEntry() CTEntry {
	c := CTEntry{Family: "ipv4", ProtoNum: int(e.Proto), Proto: ctProtoName(int(e.Proto)), Original: e.ctTuple(e.Orig),
		Reply: e.ctTuple(e.Reply), Status: e.Status, Timeout: e.Timeout, Mark: e.Mark, Zone: e.Zone, ReplyZone: e.ReplyZone}
	if e.Family == 6 {
		c.Family = "ipv6"
	}
	if int(e.TCPState) < len(ctTCPStates) {
		c.State = ctTCPStates[e.TCPState]
	}
	return c
}

// ctsTCPInfo is the TCP part of CTA_PROTOINFO.
type ctsTCPInfo struct {
	ok     bool
	state  uint8
	wscale [2]uint8
	flags  [2]uint8
}

// ctTCPInfo reads the TCP protoinfo of a ctnetlink message (nfgenmsg and attributes).
func ctTCPInfo(msg []byte) (ti ctsTCPInfo) {
	defer recoverInput("conntrack protoinfo", nil)
	if len(msg) < 4 {
		return ti
	}
	pi, ok := parseAttrs(msg[4:])[ctaProtoinfo]
	if !ok {
		return ti
	}
	tcp := parseAttrs(parseAttrs(pi)[ctaProtoinfoTCP])
	s := tcp[ctaProtoinfoTCPState]
	if len(s) != 1 {
		return ti
	}
	ti.ok, ti.state = true, s[0]
	for i, k := range []uint16{ctaProtoinfoWSOrig, ctaProtoinfoWSRepl} {
		if v := tcp[k]; len(v) == 1 {
			ti.wscale[i] = v[0]
		}
	}
	for i, k := range []uint16{ctaProtoinfoFlOrig, ctaProtoinfoFlRepl} {
		if v := tcp[k]; len(v) == 2 {
			ti.flags[i] = v[0]
		}
	}
	return ti
}

// ---------------------------------------------------------------- wire format

type ctsHeader struct {
	Type, Flags uint8
	Node        uint32
	Seq         uint32
	Arg         uint32
	Time        uint32
}

var errCTSAuth = errors.New("conntrack sync: bad message authentication code")

func ctsAddrLen(fam uint8) int {
	if fam == 6 {
		return 16
	}
	return 4
}

func ctsEntryLen(e *ctsEntry) int { return 25 + 2*(2*ctsAddrLen(e.Family)+8) }

// appendCTSEntry appends one entry.
func appendCTSEntry(b []byte, e *ctsEntry) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(ctsEntryLen(e)))
	b = append(b, e.Family, e.Proto)
	b = binary.BigEndian.AppendUint32(b, e.Status)
	b = binary.BigEndian.AppendUint32(b, e.Timeout)
	b = binary.BigEndian.AppendUint32(b, e.Mark)
	b = binary.BigEndian.AppendUint16(b, e.Zone)
	b = binary.BigEndian.AppendUint16(b, e.ReplyZone)
	b = append(b, e.TCPState, e.WScale[0], e.WScale[1], e.TCPFlags[0], e.TCPFlags[1])
	for _, t := range []ctsTuple{e.Orig, e.Reply} {
		if e.Family == 6 {
			s, d := t.Src.As16(), t.Dst.As16()
			b = append(append(b, s[:]...), d[:]...)
		} else {
			s, d := t.Src.As4(), t.Dst.As4()
			b = append(append(b, s[:]...), d[:]...)
		}
		b = binary.BigEndian.AppendUint16(b, t.SPort)
		b = binary.BigEndian.AppendUint16(b, t.DPort)
		b = binary.BigEndian.AppendUint16(b, t.ICMPID)
		b = append(b, t.ICMPType, t.ICMPCode)
	}
	return b
}

// parseCTSEntry reads one entry and returns the rest of the buffer.
func parseCTSEntry(b []byte) (e ctsEntry, rest []byte, err error) {
	if len(b) < 2 {
		return e, nil, fmt.Errorf("conntrack sync: short entry")
	}
	n := int(binary.BigEndian.Uint16(b))
	if n < 25 || n > len(b) {
		return e, nil, fmt.Errorf("conntrack sync: entry length %d", n)
	}
	x, rest := b[2:n], b[n:]
	e.Family, e.Proto = x[0], x[1]
	if e.Family != 4 && e.Family != 6 {
		return e, nil, fmt.Errorf("conntrack sync: family %d", e.Family)
	}
	al := ctsAddrLen(e.Family)
	if len(x) < 23+2*(2*al+8) {
		return e, nil, fmt.Errorf("conntrack sync: short entry")
	}
	e.Status = binary.BigEndian.Uint32(x[2:])
	e.Timeout = binary.BigEndian.Uint32(x[6:])
	e.Mark = binary.BigEndian.Uint32(x[10:])
	e.Zone = binary.BigEndian.Uint16(x[14:])
	e.ReplyZone = binary.BigEndian.Uint16(x[16:])
	e.TCPState, e.WScale[0], e.WScale[1], e.TCPFlags[0], e.TCPFlags[1] = x[18], x[19], x[20], x[21], x[22]
	x = x[23:]
	addr := func(p []byte) netip.Addr {
		if al == 16 {
			return netip.AddrFrom16([16]byte(p))
		}
		return netip.AddrFrom4([4]byte(p))
	}
	for _, t := range []*ctsTuple{&e.Orig, &e.Reply} {
		t.Src, t.Dst = addr(x[:al]), addr(x[al:2*al])
		x = x[2*al:]
		t.SPort, t.DPort, t.ICMPID = binary.BigEndian.Uint16(x), binary.BigEndian.Uint16(x[2:]), binary.BigEndian.Uint16(x[4:])
		t.ICMPType, t.ICMPCode = x[6], x[7]
		x = x[8:]
	}
	return e, rest, nil
}

func appendCTSHeader(b []byte, h ctsHeader) []byte {
	b = append(b, ctsMagic...)
	b = append(b, ctsVersion, h.Type, h.Flags, 0)
	b = binary.BigEndian.AppendUint32(b, h.Node)
	b = binary.BigEndian.AppendUint32(b, h.Seq)
	b = binary.BigEndian.AppendUint32(b, h.Arg)
	return binary.BigEndian.AppendUint32(b, h.Time)
}

// sealCTS appends the HMAC of msg.
func sealCTS(msg, key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(msg)
}

// encodeCTS builds a whole message.
func encodeCTS(h ctsHeader, es []ctsEntry, key []byte) []byte {
	b := appendCTSHeader(make([]byte, 0, ctsMaxMsg+ctsMACLen), h)
	if h.Type == ctsUpdate || h.Type == ctsDestroy {
		b = binary.BigEndian.AppendUint16(b, uint16(len(es)))
		for i := range es {
			b = appendCTSEntry(b, &es[i])
		}
	}
	return sealCTS(b, key)
}

// decodeCTS checks a message's authentication code and reads it.
func decodeCTS(b, key []byte) (h ctsHeader, es []ctsEntry, err error) {
	defer recoverInput("conntrack sync message", &err)
	if len(b) < ctsHdrLen+ctsMACLen || string(b[:4]) != ctsMagic {
		return h, nil, fmt.Errorf("conntrack sync: not a sync message")
	}
	if b[4] != ctsVersion {
		return h, nil, fmt.Errorf("conntrack sync: version %d", b[4])
	}
	body, mac := b[:len(b)-ctsMACLen], b[len(b)-ctsMACLen:]
	m := hmac.New(sha256.New, key)
	m.Write(body)
	if !hmac.Equal(m.Sum(nil), mac) {
		return h, nil, errCTSAuth
	}
	h = ctsHeader{Type: b[5], Flags: b[6], Node: binary.BigEndian.Uint32(b[8:]), Seq: binary.BigEndian.Uint32(b[12:]),
		Arg: binary.BigEndian.Uint32(b[16:]), Time: binary.BigEndian.Uint32(b[20:])}
	x := body[ctsHdrLen:]
	switch h.Type {
	case ctsUpdate, ctsDestroy:
		if len(x) < 2 {
			return h, nil, fmt.Errorf("conntrack sync: short body")
		}
		n := int(binary.BigEndian.Uint16(x))
		x = x[2:]
		for range n {
			var e ctsEntry
			if e, x, err = parseCTSEntry(x); err != nil {
				return h, nil, err
			}
			es = append(es, e)
		}
	case ctsBulkReq, ctsBulkBegin, ctsBulkEnd, ctsHello:
	default:
		return h, nil, fmt.Errorf("conntrack sync: message type %d", h.Type)
	}
	return h, es, nil
}

// ---------------------------------------------------------------- ctnetlink

// ctsCommitStatus is the status a created entry may carry: the kernel refuses
// to change EXPECTED, CONFIRMED and DYING, and a created entry is confirmed.
func ctsCommitStatus(s uint32) uint32 {
	return (s | ipsConfirmed) &^ (ipsExpected | ipsDying | ipsTemplate | ipsUntracked | ipsOffload | ipsHWOffload)
}

// invert is the reply tuple of an untranslated connection.
func (t ctsTuple) invert(proto uint8) ctsTuple {
	r := ctsTuple{Src: t.Dst, Dst: t.Src, SPort: t.DPort, DPort: t.SPort, ICMPID: t.ICMPID, ICMPCode: t.ICMPCode}
	switch {
	case proto == 1 && t.ICMPType == 8:
		r.ICMPType = 0
	case proto == 58 && t.ICMPType == 128:
		r.ICMPType = 129
	default:
		r.ICMPType = t.ICMPType
	}
	return r
}

// ctsTuples writes the tuples, and the zones as the kernel takes them: CTA_ZONE for both
// directions, or a CTA_TUPLE_ZONE in the one direction that has a zone.
func ctsTuples(e *ctsEntry, b []byte, reply ctsTuple, withReply bool) []byte {
	orig := encodeCTTuple(e.ctTuple(e.Orig), int(e.Proto))
	rep := encodeCTTuple(e.ctTuple(reply), int(e.Proto))
	switch {
	case e.Zone != 0 && e.Zone == e.ReplyZone:
		b = nlNested(b, ctaTupleOrig, orig)
		if withReply {
			b = nlNested(b, ctaTupleReply, rep)
		}
		return rtattr(b, ctaZone, be16(e.Zone))
	case e.Zone != 0:
		orig = rtattr(orig, ctaTupleZone, be16(e.Zone))
	case e.ReplyZone != 0:
		rep = rtattr(rep, ctaTupleZone, be16(e.ReplyZone))
	}
	b = nlNested(b, ctaTupleOrig, orig)
	if withReply {
		b = nlNested(b, ctaTupleReply, rep)
	}
	return b
}

// ctsNATRange is a CTA_NAT_SRC or CTA_NAT_DST of exactly one address and port.
func ctsNATRange(a netip.Addr, port uint16, withPort bool) []byte {
	var b []byte
	if a.Is4() {
		x := a.As4()
		b = rtattr(rtattr(nil, ctaNATV4MinIP, x[:]), ctaNATV4MaxIP, x[:])
	} else {
		x := a.As16()
		b = rtattr(rtattr(nil, ctaNATV6MinIP, x[:]), ctaNATV6MaxIP, x[:])
	}
	if withPort {
		b = nlNested(b, ctaNATProto, rtattr(rtattr(nil, ctaProtoNATPortMin, be16(port)), ctaProtoNATPortMax, be16(port)))
	}
	return b
}

// ctsTCPProtoinfo is CTA_PROTOINFO for a committed TCP connection: its state and
// window scales, and the "be liberal" flag in both directions: the new master
// never saw the window, so it must not judge segments by it.
func ctsTCPProtoinfo(e *ctsEntry, withScale bool) []byte {
	tcp := rtattr(nil, ctaProtoinfoTCPState, []byte{e.TCPState})
	if withScale {
		tcp = rtattr(tcp, ctaProtoinfoWSOrig, []byte{e.WScale[0]})
		tcp = rtattr(tcp, ctaProtoinfoWSRepl, []byte{e.WScale[1]})
	}
	lib := []byte{ctTCPFlagBeLiberal, ctTCPFlagBeLiberal}
	tcp = rtattr(tcp, ctaProtoinfoFlOrig, lib)
	tcp = rtattr(tcp, ctaProtoinfoFlRepl, lib)
	return nlNested(nil, ctaProtoinfo, nlNested(nil, ctaProtoinfoTCP, tcp))
}

func ctsHasPorts(proto uint8) bool { return proto == 6 || proto == 17 || proto == 132 || proto == 136 }

// encodeCTSCreate is the body of an IPCTNL_MSG_CT_NEW with NLM_F_CREATE for a
// synchronised connection. The kernel works out the reply tuple from the NAT
// bindings, as it does for a packet: the reply tuple given is the inverse of the
// original, and CTA_NAT_SRC/CTA_NAT_DST name the translated source (the reply's
// destination) and destination (the reply's source), with their ports.
func encodeCTSCreate(e *ctsEntry, markMask uint32, minTimeout uint32) []byte {
	b := []byte{ctFamily(map[uint8]string{4: "ipv4", 6: "ipv6"}[e.Family]), 0, 0, 0}
	b = ctsTuples(e, b, e.Orig.invert(e.Proto), true)
	b = rtattr(b, ctaStatus, be32(ctsCommitStatus(e.Status)))
	b = rtattr(b, ctaTimeout, be32(max(e.Timeout, minTimeout)))
	if m := e.Mark & markMask; m != 0 {
		b = rtattr(b, ctaMark, be32(m))
	}
	port := func(t ctsTuple, src bool) uint16 {
		if e.icmp() {
			return t.ICMPID
		}
		if src {
			return t.SPort
		}
		return t.DPort
	}
	withPort := ctsHasPorts(e.Proto) || e.icmp()
	if e.Status&ipsSrcNAT != 0 {
		b = nlNested(b, ctaNATSrc, ctsNATRange(e.Reply.Dst, port(e.Reply, false), withPort))
	}
	if e.Status&ipsDstNAT != 0 {
		b = nlNested(b, ctaNATDst, ctsNATRange(e.Reply.Src, port(e.Reply, true), withPort))
	}
	if e.Proto == 6 && e.TCPState != ctsNoTCPState {
		b = append(b, ctsTCPProtoinfo(e, true)...)
	}
	return b
}

// encodeCTSUpdate is the body of an IPCTNL_MSG_CT_NEW without NLM_F_CREATE: it
// changes an entry the kernel already has (a connection that went through this
// router before) to the synchronised timeout, TCP state with "be liberal", and the
// mark bits under markMask. It leaves the tuples and the NAT binding alone: the
// kernel cannot change them.
func encodeCTSUpdate(e *ctsEntry, markMask uint32, timeout uint32) []byte {
	b := []byte{ctFamily(map[uint8]string{4: "ipv4", 6: "ipv6"}[e.Family]), 0, 0, 0}
	b = ctsTuples(e, b, ctsTuple{}, false)
	b = rtattr(b, ctaTimeout, be32(timeout))
	if markMask != 0 {
		b = rtattr(b, ctaMark, be32(e.Mark&markMask))
		b = rtattr(b, ctaMarkMask, be32(markMask))
	}
	if e.Proto == 6 && e.TCPState != ctsNoTCPState {
		b = append(b, ctsTCPProtoinfo(e, false)...)
	}
	return b
}
