package main

import (
	"encoding/binary"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// ctMsg builds an IPCTNL_MSG_CT_NEW payload as the kernel sends it.
type ctMsgSpec struct {
	family       byte
	proto        byte
	orig, reply  CTTuple
	status       uint32
	timeout      uint32
	mark, id     uint32
	zone         uint16
	origZone     uint16 // a zone of one direction, in its tuple
	replyZone    uint16
	tcpState     int // -1: none
	packets, byt uint64
}

func ctTupleBytes(t CTTuple, proto byte) []byte {
	var ip, pr []byte
	if t.Src.Is4() {
		ip = rtattr(ip, ctaIPv4Src, t.Src.AsSlice())
		ip = rtattr(ip, ctaIPv4Dst, t.Dst.AsSlice())
	} else {
		ip = rtattr(ip, ctaIPv6Src, t.Src.AsSlice())
		ip = rtattr(ip, ctaIPv6Dst, t.Dst.AsSlice())
	}
	pr = rtattr(pr, ctaProtoNum, []byte{proto})
	switch proto {
	case 1:
		pr = rtattr(pr, ctaProtoICMPID, binary.BigEndian.AppendUint16(nil, t.ICMPID))
		pr = rtattr(pr, ctaProtoICMPType, []byte{*t.ICMPType})
		pr = rtattr(pr, ctaProtoICMPCode, []byte{*t.ICMPCode})
	case 58:
		pr = rtattr(pr, ctaProtoICMP6ID, binary.BigEndian.AppendUint16(nil, t.ICMPID))
		pr = rtattr(pr, ctaProtoICMP6Typ, []byte{*t.ICMPType})
		pr = rtattr(pr, ctaProtoICMP6Cod, []byte{*t.ICMPCode})
	case 6, 17:
		pr = rtattr(pr, ctaProtoSrcPort, binary.BigEndian.AppendUint16(nil, t.SPort))
		pr = rtattr(pr, ctaProtoDstPort, binary.BigEndian.AppendUint16(nil, t.DPort))
	}
	var b []byte
	b = rtattr(b, ctaTupleIP|0x8000, ip)
	return rtattr(b, ctaTupleProto|0x8000, pr)
}

func ctMsg(s ctMsgSpec) []byte {
	m := []byte{s.family, 0, 0, 0}
	tuple := func(t CTTuple, zone uint16) []byte {
		b := ctTupleBytes(t, s.proto)
		if zone != 0 {
			b = rtattr(b, ctaTupleZone, binary.BigEndian.AppendUint16(nil, zone))
		}
		return b
	}
	m = rtattr(m, ctaTupleOrig|0x8000, tuple(s.orig, s.origZone))
	m = rtattr(m, ctaTupleReply|0x8000, tuple(s.reply, s.replyZone))
	m = rtattr(m, ctaStatus, binary.BigEndian.AppendUint32(nil, s.status))
	m = rtattr(m, ctaTimeout, binary.BigEndian.AppendUint32(nil, s.timeout))
	m = rtattr(m, ctaMark, binary.BigEndian.AppendUint32(nil, s.mark))
	m = rtattr(m, ctaID, binary.BigEndian.AppendUint32(nil, s.id))
	if s.zone != 0 {
		m = rtattr(m, ctaZone, binary.BigEndian.AppendUint16(nil, s.zone))
	}
	if s.tcpState >= 0 {
		st := rtattr(nil, ctaProtoinfoTCPState, []byte{byte(s.tcpState)})
		m = rtattr(m, ctaProtoinfo|0x8000, rtattr(nil, ctaProtoinfoTCP|0x8000, st))
	}
	cnt := rtattr(rtattr(nil, 1, binary.BigEndian.AppendUint64(nil, s.packets)), 2, binary.BigEndian.AppendUint64(nil, s.byt))
	m = rtattr(m, ctaCountersOrig|0x8000, cnt)
	return rtattr(m, ctaCountersRepl|0x8000, cnt)
}

func tup(src string, sp uint16, dst string, dp uint16) CTTuple {
	return CTTuple{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), SPort: sp, DPort: dp}
}

func u8p(v uint8) *uint8 { return &v }

// Typical entries: an overloaded TCP connection, a port forward, a hairpin, a
// plain IPv6 connection, a ping and an untranslated UDP flow.
func ctSamples() []CTEntry {
	specs := []ctMsgSpec{
		{family: 2, proto: 6, orig: tup("10.1.0.2", 40000, "198.51.100.7", 443), reply: tup("198.51.100.7", 443, "203.0.113.2", 40000),
			status: ipsSrcNAT | ipsAssured | ipsSeenReply | 0x8, timeout: 431999, id: 11, tcpState: 3, packets: 4, byt: 400},
		{family: 2, proto: 6, orig: tup("192.0.2.9", 5555, "203.0.113.2", 8443), reply: tup("10.1.0.5", 443, "192.0.2.9", 5555),
			status: ipsDstNAT | ipsSeenReply | 0x8, timeout: 100, id: 12, tcpState: 1},
		{family: 2, proto: 6, orig: tup("10.1.0.3", 6000, "203.0.113.2", 8443), reply: tup("10.1.0.5", 443, "10.1.0.1", 6000),
			status: ipsDstNAT | ipsSrcNAT | 0x8, timeout: 60, id: 13, tcpState: 3},
		{family: 10, proto: 17, orig: tup("fd00:10::5", 5353, "2001:db8::1", 53), reply: tup("2001:db8::1", 53, "2001:db8:66::5", 5353),
			status: ipsSrcNAT | 0x8, timeout: 30, id: 14, zone: 7, tcpState: -1},
		{family: 2, proto: 1, orig: CTTuple{Src: netip.MustParseAddr("10.1.0.2"), Dst: netip.MustParseAddr("192.0.2.1"), ICMPID: 77, ICMPType: u8p(8), ICMPCode: u8p(0)},
			reply:  CTTuple{Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("203.0.113.2"), ICMPID: 77, ICMPType: u8p(0), ICMPCode: u8p(0)},
			status: ipsSrcNAT | 0x8, timeout: 29, id: 15, tcpState: -1},
		{family: 2, proto: 17, orig: tup("10.1.0.1", 123, "10.1.0.9", 123), reply: tup("10.1.0.9", 123, "10.1.0.1", 123),
			status: 0x8, timeout: 20, id: 16, mark: 0x20000000, tcpState: -1},
	}
	var out []CTEntry
	for _, s := range specs {
		e, err := parseCTEntry(ctMsg(s))
		if err != nil {
			panic(err)
		}
		out = append(out, e)
	}
	return out
}

func TestConntrackParse(t *testing.T) {
	es := ctSamples()
	e := es[0]
	if e.Family != "ipv4" || e.Proto != "tcp" || e.State != "ESTABLISHED" || e.Timeout != 431999 || e.ID != 11 ||
		e.Original.String() != "10.1.0.2:40000 -> 198.51.100.7:443" || e.Reply.String() != "198.51.100.7:443 -> 203.0.113.2:40000" ||
		e.OrigPackets != 4 || e.ReplyBytes != 400 || !e.SNAT() || e.DNAT() || strings.Join(e.Flags, ",") != "seen-reply,assured,snat" {
		t.Errorf("tcp entry: %+v", e)
	}
	if e := es[3]; e.Family != "ipv6" || e.Zone != 7 || e.Proto != "udp" || e.State != "" || e.Original.String() != "[fd00:10::5]:5353 -> [2001:db8::1]:53" {
		t.Errorf("ipv6 entry: %+v", e)
	}
	if e := es[4]; e.Proto != "icmp" || e.Original.String() != "10.1.0.2:77 -> 192.0.2.1:77" || *e.Original.ICMPType != 8 {
		t.Errorf("icmp entry: %+v", e)
	}
	if e := es[5]; e.Mark != 0x20000000 || e.SNAT() || e.DNAT() {
		t.Errorf("plain entry: %+v", e)
	}
	// IOS names: inside local, inside global, outside
	for i, want := range []string{
		"10.1.0.2:40000 203.0.113.2:40000 198.51.100.7:443",
		"10.1.0.5:443 203.0.113.2:8443 192.0.2.9:5555",
		"10.1.0.3:6000 10.1.0.1:6000 10.1.0.5:443",
	} {
		il, ig, out, ok := es[i].natAddrs()
		if got := il.String() + " " + ig.String() + " " + out.String(); !ok || got != want {
			t.Errorf("entry %d: natAddrs %q, want %q", i, got, want)
		}
	}
	if _, _, _, ok := es[5].natAddrs(); ok {
		t.Error("an untranslated entry has NAT addresses")
	}
}

func TestConntrackParseMalformed(t *testing.T) {
	good := ctMsg(ctMsgSpec{family: 2, proto: 6, orig: tup("10.0.0.1", 1, "10.0.0.2", 2), reply: tup("10.0.0.2", 2, "10.0.0.1", 1), tcpState: -1})
	for name, b := range map[string][]byte{
		"empty":     nil,
		"short":     {2, 0},
		"family":    append([]byte{7}, good[1:]...),
		"no tuple":  {2, 0, 0, 0},
		"truncated": good[:30],
		"bad v4": func() []byte {
			ip := rtattr(rtattr(nil, ctaIPv4Src, []byte{1, 2, 3}), ctaIPv4Dst, []byte{1, 2, 3, 4})
			tu := rtattr(rtattr(nil, ctaTupleIP|0x8000, ip), ctaTupleProto|0x8000, rtattr(nil, ctaProtoNum, []byte{6}))
			return rtattr([]byte{2, 0, 0, 0}, ctaTupleOrig|0x8000, tu)
		}(),
		"no proto": func() []byte {
			ip := rtattr(rtattr(nil, ctaIPv4Src, []byte{1, 2, 3, 4}), ctaIPv4Dst, []byte{1, 2, 3, 4})
			return rtattr([]byte{2, 0, 0, 0}, ctaTupleOrig|0x8000, rtattr(nil, ctaTupleIP|0x8000, ip))
		}(),
	} {
		if _, err := parseCTEntry(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseCTEntry(good); err != nil {
		t.Errorf("good: %v", err)
	}
}

// A delete request carries the original tuple, zone and ID, and the tuple reads
// back as it was.
func TestConntrackDeleteRequest(t *testing.T) {
	for _, e := range ctSamples() {
		b := encodeCTDelete(e)
		if b[0] != ctFamily(e.Family) {
			t.Fatalf("%s: family %d", e.Original, b[0])
		}
		a := parseAttrs(b[4:])
		got, proto, err := parseCTTuple(a[ctaTupleOrig])
		if err != nil || proto != e.ProtoNum || got.String() != e.Original.String() {
			t.Errorf("%s: tuple %v %d %v", e.Original, got, proto, err)
		}
		if binary.BigEndian.Uint32(a[ctaID]) != e.ID {
			t.Errorf("%s: id", e.Original)
		}
		if z, ok := a[ctaZone]; ok != (e.Zone != 0) || ok && binary.BigEndian.Uint16(z) != e.Zone {
			t.Errorf("%s: zone %x", e.Original, z)
		}
		// nested attributes carry NLA_F_NESTED
		if typ := binary.NativeEndian.Uint16(b[6:8]); typ != ctaTupleOrig|nlaNested {
			t.Errorf("%s: attribute type %#x", e.Original, typ)
		}
	}
}

func TestConntrackFilter(t *testing.T) {
	es := ctSamples()
	ids := func(q string) string {
		v, err := url.ParseQuery(q)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parseCTFilter(v)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		var out []string
		for _, e := range ctFilterEntries(es, f) {
			out = append(out, string(rune('0'+e.ID-10)))
		}
		return strings.Join(out, "")
	}
	for q, want := range map[string]string{
		"":                           "123456",
		"family=ipv6":                "4",
		"proto=tcp":                  "123",
		"proto=17":                   "46",
		"proto=icmp":                 "5",
		"address=198.51.100.0/24":    "1",
		"address=203.0.113.2":        "1235",
		"source=10.1.0.0/24":         "1356",
		"destination=203.0.113.2":    "23",
		"port=443":                   "123",
		"sport=5555":                 "2",
		"dport=8443":                 "23",
		"zone=7":                     "4",
		"zone=0":                     "12356",
		"nat=nat":                    "12345",
		"nat=snat":                   "1345",
		"nat=dnat":                   "23",
		"inside-local=10.1.0.5":      "2",
		"inside-global=203.0.113.2":  "125",
		"outside=198.51.100.7":       "1",
		"proto=tcp&nat=dnat&port=80": "",
		"verbose=1&vrf=red":          "123456",
	} {
		if got := ids(q); got != want {
			t.Errorf("%q: got %q, want %q", q, got, want)
		}
	}
	for _, q := range []string{"family=ipx", "proto=bogus", "proto=300", "address=10.0.0.300", "port=0", "port=70000",
		"zone=-1", "zone=70000", "nat=both", "inside-local=x", "srcport=1", "sport=a"} {
		v, _ := url.ParseQuery(q)
		if _, err := parseCTFilter(v); err == nil {
			t.Errorf("%q: accepted", q)
		}
	}
}

func TestConntrackStats(t *testing.T) {
	s := ctStats(ctSamples())
	if s.Count != 6 || s.ByProto["tcp"] != 3 || s.ByProto["udp"] != 2 || s.ByState["ESTABLISHED"] != 2 || s.NAT != 5 {
		t.Errorf("%+v", s)
	}
}
