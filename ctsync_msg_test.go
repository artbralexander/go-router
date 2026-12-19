package main

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"net/netip"
	"testing"
)

func ctsTestEntry4() ctsEntry {
	return ctsEntry{Family: 4, Proto: 6,
		Orig:   ctsTuple{Src: netip.MustParseAddr("10.1.0.10"), Dst: netip.MustParseAddr("198.51.100.7"), SPort: 40000, DPort: 443},
		Reply:  ctsTuple{Src: netip.MustParseAddr("198.51.100.7"), Dst: netip.MustParseAddr("203.0.113.1"), SPort: 443, DPort: 61001},
		Status: ipsSeenReply | ipsAssured | ipsConfirmed | ipsSrcNAT | 1<<7 | 1<<8, Timeout: 431999, Mark: 0x0100_0001,
		Zone: 1001, TCPState: 3, WScale: [2]uint8{7, 9}, TCPFlags: [2]uint8{0x22, 0x23}}
}

func ctsTestEntry6() ctsEntry {
	return ctsEntry{Family: 6, Proto: 58,
		Orig:   ctsTuple{Src: netip.MustParseAddr("2001:db8::10"), Dst: netip.MustParseAddr("2001:db8:9::1"), ICMPID: 77, ICMPType: 128},
		Reply:  ctsTuple{Src: netip.MustParseAddr("2001:db8:9::1"), Dst: netip.MustParseAddr("2001:db8::10"), ICMPID: 77, ICMPType: 129},
		Status: ipsConfirmed | ipsSeenReply, Timeout: 30, ReplyZone: 7, TCPState: ctsNoTCPState}
}

func TestCTSyncCodecRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef")
	es := []ctsEntry{ctsTestEntry4(), ctsTestEntry6()}
	h := ctsHeader{Type: ctsUpdate, Flags: ctsFlagMaster, Node: 0xdeadbeef, Seq: 42, Arg: 3, Time: 1700000000}
	b := encodeCTS(h, es, key)
	gh, ges, err := decodeCTS(b, key)
	if err != nil {
		t.Fatal(err)
	}
	if gh != h || len(ges) != 2 || ges[0] != es[0] || ges[1] != es[1] {
		t.Fatalf("got %+v %+v", gh, ges)
	}
	// every message type without a body
	for _, typ := range []uint8{ctsBulkReq, ctsBulkBegin, ctsBulkEnd, ctsHello} {
		h := ctsHeader{Type: typ, Node: 1, Seq: 9, Arg: 2, Time: 5}
		if gh, ges, err := decodeCTS(encodeCTS(h, nil, key), key); err != nil || gh != h || ges != nil {
			t.Fatalf("type %d: %+v %v %v", typ, gh, ges, err)
		}
	}
	// a wrong key, a flipped bit and a truncated message are refused
	if _, _, err := decodeCTS(b, []byte("another key 1234")); !errors.Is(err, errCTSAuth) {
		t.Fatalf("wrong key: %v", err)
	}
	x := append([]byte(nil), b...)
	x[30] ^= 1
	if _, _, err := decodeCTS(x, key); !errors.Is(err, errCTSAuth) {
		t.Fatalf("flipped bit: %v", err)
	}
	if _, _, err := decodeCTS(b[:20], key); err == nil {
		t.Fatal("short message accepted")
	}
	// an entry that claims more than the message holds, behind a valid MAC
	body := appendCTSHeader(nil, ctsHeader{Type: ctsUpdate, Node: 1, Seq: 1})
	body = binary.BigEndian.AppendUint16(body, 1)
	body = binary.BigEndian.AppendUint16(body, 500)
	if _, _, err := decodeCTS(sealCTS(body, key), key); err == nil {
		t.Fatal("bad entry length accepted")
	}
	if n := len(encodeCTS(h, nil, key)); n > ctsMaxMsg+ctsMACLen {
		t.Fatalf("message %d bytes", n)
	}
}

// TestCTSyncDecodeRandom feeds random and mutated messages with a valid MAC to
// the decoder: it must never panic, and never return entries of a bad family.
func TestCTSyncDecodeRandom(t *testing.T) {
	key := []byte("random-key-12345")
	rng := rand.New(rand.NewSource(7))
	valid := encodeCTS(ctsHeader{Type: ctsUpdate, Node: 1, Seq: 1}, []ctsEntry{ctsTestEntry4(), ctsTestEntry6()}, key)
	for i := 0; i < 20000; i++ {
		body := append([]byte(nil), valid[:len(valid)-ctsMACLen]...)
		if i%2 == 0 {
			body = body[:ctsHdrLen+rng.Intn(len(body)-ctsHdrLen+1)]
		}
		for j := rng.Intn(6); j > 0; j-- {
			k := ctsHdrLen + rng.Intn(len(body)-ctsHdrLen+1)
			if k < len(body) {
				body[k] = byte(rng.Intn(256))
			}
		}
		_, es, err := decodeCTS(sealCTS(body, key), key)
		for _, e := range es {
			if err == nil && e.Family != 4 && e.Family != 6 {
				t.Fatalf("family %d accepted", e.Family)
			}
		}
	}
}

// ctsAttrs parses a ctnetlink request body (after nfgenmsg).
func ctsAttrs(t *testing.T, b []byte) map[uint16][]byte {
	t.Helper()
	if len(b) < 4 {
		t.Fatal("short body")
	}
	return parseAttrs(b[4:])
}

func TestCTSyncCreateMessage(t *testing.T) {
	e := ctsTestEntry4()
	b := encodeCTSCreate(&e, 0x00ffffff, 10)
	if b[0] != 2 {
		t.Fatalf("family %d", b[0])
	}
	a := ctsAttrs(t, b)
	// the original tuple keeps its zone (original direction only); the reply is the inverse
	orig := parseAttrs(a[ctaTupleOrig])
	if z := orig[ctaTupleZone]; binary.BigEndian.Uint16(z) != 1001 {
		t.Fatalf("orig zone %x", z)
	}
	if _, ok := a[ctaZone]; ok {
		t.Fatal("CTA_ZONE for a one-direction zone")
	}
	rep := parseAttrs(parseAttrs(a[ctaTupleReply])[ctaTupleIP])
	if netip.AddrFrom4([4]byte(rep[ctaIPv4Src])) != e.Orig.Dst || netip.AddrFrom4([4]byte(rep[ctaIPv4Dst])) != e.Orig.Src {
		t.Fatalf("reply tuple %v", rep)
	}
	// status: confirmed, NAT bits as sent; mark under the mask
	if s := binary.BigEndian.Uint32(a[ctaStatus]); s&ipsConfirmed == 0 || s&ipsDying != 0 {
		t.Fatalf("status %#x", s)
	}
	if m := binary.BigEndian.Uint32(a[ctaMark]); m != 1 {
		t.Fatalf("mark %#x", m)
	}
	// SNAT to the reply's destination and port
	nat := parseAttrs(a[ctaNATSrc])
	if netip.AddrFrom4([4]byte(nat[ctaNATV4MinIP])) != e.Reply.Dst || netip.AddrFrom4([4]byte(nat[ctaNATV4MaxIP])) != e.Reply.Dst {
		t.Fatalf("nat %v", nat)
	}
	pp := parseAttrs(nat[ctaNATProto])
	if binary.BigEndian.Uint16(pp[ctaProtoNATPortMin]) != 61001 || binary.BigEndian.Uint16(pp[ctaProtoNATPortMax]) != 61001 {
		t.Fatalf("nat port %v", pp)
	}
	if _, ok := a[ctaNATDst]; ok {
		t.Fatal("DNAT without the status bit")
	}
	// TCP: state, window scales, "be liberal" both ways
	tcp := parseAttrs(parseAttrs(a[ctaProtoinfo])[ctaProtoinfoTCP])
	if tcp[ctaProtoinfoTCPState][0] != 3 || tcp[ctaProtoinfoWSOrig][0] != 7 || tcp[ctaProtoinfoWSRepl][0] != 9 ||
		tcp[ctaProtoinfoFlOrig][0] != ctTCPFlagBeLiberal || tcp[ctaProtoinfoFlRepl][1] != ctTCPFlagBeLiberal {
		t.Fatalf("protoinfo %v", tcp)
	}
	if to := binary.BigEndian.Uint32(a[ctaTimeout]); to != 431999 {
		t.Fatalf("timeout %d", to)
	}

	// IPv6 ICMP with a reply-direction zone and a short timeout
	e6 := ctsTestEntry6()
	a = ctsAttrs(t, encodeCTSCreate(&e6, 0xffffffff, 60))
	if z := parseAttrs(a[ctaTupleReply])[ctaTupleZone]; binary.BigEndian.Uint16(z) != 7 {
		t.Fatalf("reply zone %x", z)
	}
	rp := parseAttrs(parseAttrs(a[ctaTupleReply])[ctaTupleProto])
	if rp[ctaProtoICMP6Typ][0] != 129 || binary.BigEndian.Uint16(rp[ctaProtoICMP6ID]) != 77 {
		t.Fatalf("icmpv6 reply %v", rp)
	}
	if to := binary.BigEndian.Uint32(a[ctaTimeout]); to != 60 {
		t.Fatalf("timeout %d", to)
	}
	if _, ok := a[ctaProtoinfo]; ok {
		t.Fatal("protoinfo for icmpv6")
	}

	// both directions in one zone: CTA_ZONE
	e.ReplyZone = e.Zone
	if a = ctsAttrs(t, encodeCTSCreate(&e, 0, 0)); binary.BigEndian.Uint16(a[ctaZone]) != 1001 {
		t.Fatal("no CTA_ZONE")
	}
	if _, ok := a[ctaMark]; ok {
		t.Fatal("mark with mask 0")
	}

	// update: no reply tuple, no NAT, mark with its mask
	u := ctsAttrs(t, encodeCTSUpdate(&e, 0x00ffffff, 30))
	if _, ok := u[ctaTupleReply]; ok {
		t.Fatal("reply tuple in an update")
	}
	if binary.BigEndian.Uint32(u[ctaMarkMask]) != 0x00ffffff || binary.BigEndian.Uint32(u[ctaMark]) != 1 || binary.BigEndian.Uint32(u[ctaTimeout]) != 30 {
		t.Fatalf("update %v", u)
	}
	if _, ok := u[ctaNATSrc]; ok {
		t.Fatal("NAT in an update")
	}
}

func TestCTSyncCommitStatus(t *testing.T) {
	s := ctsCommitStatus(ipsExpected | ipsDying | ipsSrcNAT | ipsAssured | ipsOffload)
	if s != ipsConfirmed|ipsSrcNAT|ipsAssured {
		t.Fatalf("%#x", s)
	}
}

func TestCTSyncFromParsedEntry(t *testing.T) {
	// a conntrack event as the kernel sends it, through parseCTEntry and ctTCPInfo
	e := ctsTestEntry4()
	msg := encodeCTSCreate(&e, 0xffffffff, 0)
	c, err := parseCTEntry(msg)
	if err != nil {
		t.Fatal(err)
	}
	ti := ctTCPInfo(msg)
	if !ti.ok || ti.state != 3 || ti.wscale != [2]uint8{7, 9} {
		t.Fatalf("tcp info %+v", ti)
	}
	got := ctsFromCT(&c, ti)
	if got.Orig != e.Orig || got.Zone != 1001 || got.Mark != e.Mark || got.TCPState != 3 {
		t.Fatalf("got %+v", got)
	}
	back := got.ctEntry()
	if back.Original.String() != "10.1.0.10:40000 -> 198.51.100.7:443" || back.State != "ESTABLISHED" {
		t.Fatalf("ctEntry %+v", back)
	}
}
