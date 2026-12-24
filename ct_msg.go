package main

// Connection tracking over ctnetlink (NETLINK_NETFILTER, subsystem CTNETLINK):
// the messages that list and delete conntrack entries, and the filter that
// "show conntrack", "show ip nat translations", their clear commands and "show
// firewall acceleration flows" apply to them. Portable, so it is tested
// everywhere; the socket side is in ct_linux.go.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
)

const (
	ctaTupleOrig    = 1
	ctaTupleReply   = 2
	ctaStatus       = 3
	ctaProtoinfo    = 4
	ctaTimeout      = 7
	ctaMark         = 8
	ctaCountersOrig = 9
	ctaCountersRepl = 10
	ctaID           = 12
	ctaZone         = 18

	ctaTupleIP    = 1
	ctaTupleProto = 2
	ctaTupleZone  = 3

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum      = 1
	ctaProtoSrcPort  = 2
	ctaProtoDstPort  = 3
	ctaProtoICMPID   = 4
	ctaProtoICMPType = 5
	ctaProtoICMPCode = 6
	ctaProtoICMP6ID  = 7
	ctaProtoICMP6Typ = 8
	ctaProtoICMP6Cod = 9

	ctaProtoinfoTCP      = 1
	ctaProtoinfoTCPState = 1

	ctaCountersPackets = 1
	ctaCountersBytes   = 2

	// message types: NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_*
	ctMsgGet    = 1<<8 | 1
	ctMsgDelete = 1<<8 | 2

	ipsSeenReply = 1 << 1
	ipsAssured   = 1 << 2
	ipsSrcNAT    = 1 << 4
	ipsDstNAT    = 1 << 5
	ipsOffload   = 1 << 14
	ipsHWOffload = 1 << 15

	nlaNested = 0x8000
)

// CTTuple is one direction of a connection. Ports are zero for protocols without
// them; ICMP uses ICMPID, ICMPType and ICMPCode instead.
type CTTuple struct {
	Src      netip.Addr `json:"src"`
	Dst      netip.Addr `json:"dst"`
	SPort    uint16     `json:"sport,omitempty"`
	DPort    uint16     `json:"dport,omitempty"`
	ICMPID   uint16     `json:"icmp_id,omitempty"`
	ICMPType *uint8     `json:"icmp_type,omitempty"`
	ICMPCode *uint8     `json:"icmp_code,omitempty"`
}

// String is "src:port -> dst:port" (ICMP: the identifier as both ports), or
// "src -> dst" for protocols without ports.
func (t CTTuple) String() string {
	ep := func(a netip.Addr, p uint16) string {
		if t.ICMPType != nil {
			p = t.ICMPID
		} else if p == 0 {
			return a.String()
		}
		return netip.AddrPortFrom(a, p).String()
	}
	return ep(t.Src, t.SPort) + " -> " + ep(t.Dst, t.DPort)
}

// CTEntry is one conntrack entry.
type CTEntry struct {
	ID           uint32   `json:"id"`
	Family       string   `json:"family"` // ipv4 | ipv6
	Proto        string   `json:"proto"`  // tcp, udp, icmp, icmpv6, gre, ... or the number
	ProtoNum     int      `json:"proto_num"`
	Original     CTTuple  `json:"original"`
	Reply        CTTuple  `json:"reply"`
	State        string   `json:"state,omitempty"` // TCP state
	Status       uint32   `json:"status"`
	Flags        []string `json:"flags,omitempty"`
	Timeout      uint32   `json:"timeout"` // seconds left
	Mark         uint32   `json:"mark,omitempty"`
	Zone         uint16   `json:"zone,omitempty"`       // of the original direction
	ReplyZone    uint16   `json:"reply_zone,omitempty"` // of the reply direction
	VRF          string   `json:"vrf,omitempty"`        // whose zone it is (nat_vrf.go)
	OrigPackets  uint64   `json:"orig_packets,omitempty"`
	OrigBytes    uint64   `json:"orig_bytes,omitempty"`
	ReplyPackets uint64   `json:"reply_packets,omitempty"`
	ReplyBytes   uint64   `json:"reply_bytes,omitempty"`
}

func (e *CTEntry) SNAT() bool { return e.Status&ipsSrcNAT != 0 }
func (e *CTEntry) DNAT() bool { return e.Status&ipsDstNAT != 0 }

var ctProtoNames = map[int]string{1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 51: "ah", 58: "icmpv6", 132: "sctp", 136: "udplite"}

func ctProtoName(n int) string {
	if s, ok := ctProtoNames[n]; ok {
		return s
	}
	return strconv.Itoa(n)
}

var ctTCPStates = []string{"NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2"}

// parseCTTuple reads CTA_TUPLE_ORIG or CTA_TUPLE_REPLY and returns the protocol.
func parseCTTuple(b []byte) (CTTuple, int, error) {
	var t CTTuple
	a := parseAttrs(b)
	ipa := parseAttrs(a[ctaTupleIP])
	pa := parseAttrs(a[ctaTupleProto])
	if v, ok := ipa[ctaIPv4Src]; ok {
		d := ipa[ctaIPv4Dst]
		if len(v) != 4 || len(d) != 4 {
			return t, 0, fmt.Errorf("conntrack: bad IPv4 tuple")
		}
		t.Src, t.Dst = netip.AddrFrom4([4]byte(v)), netip.AddrFrom4([4]byte(d))
	} else if v, ok := ipa[ctaIPv6Src]; ok {
		d := ipa[ctaIPv6Dst]
		if len(v) != 16 || len(d) != 16 {
			return t, 0, fmt.Errorf("conntrack: bad IPv6 tuple")
		}
		t.Src, t.Dst = netip.AddrFrom16([16]byte(v)), netip.AddrFrom16([16]byte(d))
	} else {
		return t, 0, fmt.Errorf("conntrack: tuple without addresses")
	}
	v := pa[ctaProtoNum]
	if len(v) != 1 {
		return t, 0, fmt.Errorf("conntrack: tuple without a protocol")
	}
	proto := int(v[0])
	u16 := func(k uint16) uint16 {
		if x := pa[k]; len(x) == 2 {
			return binary.BigEndian.Uint16(x)
		}
		return 0
	}
	u8 := func(k uint16) *uint8 {
		if x := pa[k]; len(x) == 1 {
			v := x[0]
			return &v
		}
		return nil
	}
	t.SPort, t.DPort = u16(ctaProtoSrcPort), u16(ctaProtoDstPort)
	switch proto {
	case 1:
		t.ICMPID, t.ICMPType, t.ICMPCode = u16(ctaProtoICMPID), u8(ctaProtoICMPType), u8(ctaProtoICMPCode)
	case 58:
		t.ICMPID, t.ICMPType, t.ICMPCode = u16(ctaProtoICMP6ID), u8(ctaProtoICMP6Typ), u8(ctaProtoICMP6Cod)
	}
	return t, proto, nil
}

// parseCTEntry reads one IPCTNL_MSG_CT_NEW message: the payload after nlmsghdr,
// which is nfgenmsg followed by attributes.
func parseCTEntry(msg []byte) (e CTEntry, err error) {
	defer recoverInput("conntrack entry", &err)
	if len(msg) < 4 {
		return e, fmt.Errorf("conntrack: short message")
	}
	switch msg[0] {
	case 2:
		e.Family = "ipv4"
	case 10:
		e.Family = "ipv6"
	default:
		return e, fmt.Errorf("conntrack: family %d", msg[0])
	}
	a := parseAttrs(msg[4:])
	if e.Original, e.ProtoNum, err = parseCTTuple(a[ctaTupleOrig]); err != nil {
		return e, err
	}
	if r, ok := a[ctaTupleReply]; ok {
		if e.Reply, _, err = parseCTTuple(r); err != nil {
			return e, err
		}
	}
	e.Proto = ctProtoName(e.ProtoNum)
	be32 := func(k uint16) uint32 {
		if x := a[k]; len(x) == 4 {
			return binary.BigEndian.Uint32(x)
		}
		return 0
	}
	e.Status, e.Timeout, e.Mark, e.ID = be32(ctaStatus), be32(ctaTimeout), be32(ctaMark), be32(ctaID)
	// a zone of both directions is CTA_ZONE, one of a single direction is in
	// that direction's tuple
	if z := a[ctaZone]; len(z) == 2 {
		e.Zone = binary.BigEndian.Uint16(z)
		e.ReplyZone = e.Zone
	}
	if z := parseAttrs(a[ctaTupleOrig])[ctaTupleZone]; len(z) == 2 {
		e.Zone = binary.BigEndian.Uint16(z)
	}
	if z := parseAttrs(a[ctaTupleReply])[ctaTupleZone]; len(z) == 2 {
		e.ReplyZone = binary.BigEndian.Uint16(z)
	}
	if pi, ok := a[ctaProtoinfo]; ok {
		tcp := parseAttrs(parseAttrs(pi)[ctaProtoinfoTCP])
		if s := tcp[ctaProtoinfoTCPState]; len(s) == 1 && int(s[0]) < len(ctTCPStates) {
			e.State = ctTCPStates[s[0]]
		}
	}
	e.OrigPackets, e.OrigBytes = ctCounters(a[ctaCountersOrig])
	e.ReplyPackets, e.ReplyBytes = ctCounters(a[ctaCountersRepl])
	for _, f := range []struct {
		bit  uint32
		name string
	}{{ipsSeenReply, "seen-reply"}, {ipsAssured, "assured"}, {ipsSrcNAT, "snat"}, {ipsDstNAT, "dnat"}, {ipsOffload, "offload"}, {ipsHWOffload, "hw-offload"}} {
		if e.Status&f.bit != 0 {
			e.Flags = append(e.Flags, f.name)
		}
	}
	return e, nil
}

func ctCounters(b []byte) (uint64, uint64) {
	a := parseAttrs(b)
	v := func(t uint16) uint64 {
		if x := a[t]; len(x) == 8 {
			return binary.BigEndian.Uint64(x)
		}
		return 0
	}
	return v(ctaCountersPackets), v(ctaCountersBytes)
}

// parseCTFlow reads one entry for "show firewall acceleration flows"; ok only
// for an offloaded connection.
func parseCTFlow(msg []byte) (FlowEntry, bool) {
	e, err := parseCTEntry(msg)
	if err != nil || e.Status&ipsOffload == 0 {
		return FlowEntry{}, false
	}
	return FlowEntry{Proto: e.Proto, Original: e.Original.String(), Reply: e.Reply.String(),
		Hardware: e.Status&ipsHWOffload != 0,
		Packets:  e.OrigPackets + e.ReplyPackets, Bytes: e.OrigBytes + e.ReplyBytes}, true
}

// ---------------------------------------------------------------- requests

func nlNested(b []byte, typ uint16, inner []byte) []byte { return rtattr(b, typ|nlaNested, inner) }

func be16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// encodeCTTuple writes a tuple's addresses and protocol.
func encodeCTTuple(t CTTuple, proto int) []byte {
	var ip []byte
	if t.Src.Is4() {
		s, d := t.Src.As4(), t.Dst.As4()
		ip = rtattr(rtattr(nil, ctaIPv4Src, s[:]), ctaIPv4Dst, d[:])
	} else {
		s, d := t.Src.As16(), t.Dst.As16()
		ip = rtattr(rtattr(nil, ctaIPv6Src, s[:]), ctaIPv6Dst, d[:])
	}
	pr := rtattr(nil, ctaProtoNum, []byte{byte(proto)})
	switch proto {
	case 1, 58:
		id, typ, code := uint16(ctaProtoICMPID), uint16(ctaProtoICMPType), uint16(ctaProtoICMPCode)
		if proto == 58 {
			id, typ, code = ctaProtoICMP6ID, ctaProtoICMP6Typ, ctaProtoICMP6Cod
		}
		pr = rtattr(pr, id, be16(t.ICMPID))
		if t.ICMPType != nil {
			pr = rtattr(pr, typ, []byte{*t.ICMPType})
		}
		if t.ICMPCode != nil {
			pr = rtattr(pr, code, []byte{*t.ICMPCode})
		}
	case 6, 17, 132, 136:
		pr = rtattr(rtattr(pr, ctaProtoSrcPort, be16(t.SPort)), ctaProtoDstPort, be16(t.DPort))
	}
	return nlNested(nlNested(nil, ctaTupleIP, ip), ctaTupleProto, pr)
}

func ctFamily(f string) byte {
	if f == "ipv6" {
		return 10
	}
	return 2
}

// encodeCTDelete is the body of an IPCTNL_MSG_CT_DELETE for one entry: its
// original tuple, zone and ID, so that a connection that has taken the tuple
// since the dump is left alone.
func encodeCTDelete(e CTEntry) []byte {
	b := []byte{ctFamily(e.Family), 0, 0, 0}
	b = nlNested(b, ctaTupleOrig, encodeCTTuple(e.Original, e.ProtoNum))
	if e.Zone != 0 {
		b = rtattr(b, ctaZone, be16(e.Zone))
	}
	if e.ID != 0 {
		b = rtattr(b, ctaID, be32(e.ID))
	}
	return b
}

// ---------------------------------------------------------------- filters

// CTFilter selects conntrack entries. anyFilter() selects all of them.
type CTFilter struct {
	Family string       // "", ipv4, ipv6
	Proto  int          // 0: any
	Addr   netip.Prefix // any address of either tuple; invalid: any
	Src    netip.Prefix // the originator
	Dst    netip.Prefix // where the originator sent it
	Port   uint16       // any port of either tuple
	SPort  uint16       // the originator's source port
	DPort  uint16       // the original destination port
	Zone   int          // -1: any
	NAT    string       // "": any; "nat": translated; "snat", "dnat"
	// InsideLocal, InsideGlobal and Outside select NAT translations by the IOS
	// names of their addresses (see natAddrs).
	InsideLocal  netip.Addr
	InsideGlobal netip.Addr
	Outside      netip.Addr // the outside local or global address
	// OutsideGlobal selects by the outside global address; outside names the
	// translations of "ip nat outside source" (nat_outside.go)
	OutsideGlobal netip.Addr
	outside       *natOutView
	// NotSrc leaves out connections whose originator it holds (not a query
	// parameter: NAT uses it to leave NAT64's internal range alone).
	NotSrc netip.Prefix
	// VRF selects the static translations of a VRF ("default": of none) in
	// "show ip nat translations"; its connections are selected by Zone.
	VRF string
	// Mark selects the connections whose mark has these bits under MarkMask (multi-WAN; not a query parameter).
	Mark, MarkMask uint32
}

// anyFilter selects everything.
func anyFilter() CTFilter { return CTFilter{Zone: -1} }

// natAddrs names a translated connection's addresses as IOS does: the inside
// host as it is inside (local) and as the outside sees it (global), and the
// outside host. ok is false for a connection that was not translated.
func (e *CTEntry) natAddrs() (inLocal, inGlobal, outside netip.AddrPort, ok bool) {
	o, r := e.Original, e.Reply
	port := func(t CTTuple, src bool) uint16 {
		switch {
		case t.ICMPType != nil:
			return t.ICMPID
		case src:
			return t.SPort
		}
		return t.DPort
	}
	switch {
	case e.DNAT() && !e.SNAT():
		// opened from the outside to a static translation
		return netip.AddrPortFrom(r.Src, port(r, true)), netip.AddrPortFrom(o.Dst, port(o, false)), netip.AddrPortFrom(o.Src, port(o, true)), true
	case e.SNAT():
		// opened from the inside; with DNAT as well (hairpin) the outside host is
		// the one the reply comes from
		return netip.AddrPortFrom(o.Src, port(o, true)), netip.AddrPortFrom(r.Dst, port(r, false)), netip.AddrPortFrom(r.Src, port(r, true)), true
	}
	return
}

// zoneID is the zone a connection belongs to: that of its original direction,
// or else that of its reply direction (a static translation in a VRF, opened
// from the outside).
func (e *CTEntry) zoneID() uint16 {
	if e.Zone != 0 {
		return e.Zone
	}
	return e.ReplyZone
}

// Match tells whether the filter selects an entry.
func (f *CTFilter) Match(e *CTEntry) bool {
	if f.Family != "" && f.Family != e.Family || f.Proto != 0 && f.Proto != e.ProtoNum ||
		f.Zone >= 0 && uint16(f.Zone) != e.zoneID() {
		return false
	}
	if f.MarkMask != 0 && e.Mark&f.MarkMask != f.Mark {
		return false
	}
	o, r := e.Original, e.Reply
	if f.Addr.IsValid() && !f.Addr.Contains(o.Src) && !f.Addr.Contains(o.Dst) && !f.Addr.Contains(r.Src) && !f.Addr.Contains(r.Dst) ||
		f.Src.IsValid() && !f.Src.Contains(o.Src) || f.Dst.IsValid() && !f.Dst.Contains(o.Dst) || f.NotSrc.IsValid() && f.NotSrc.Contains(o.Src) {
		return false
	}
	if f.Port != 0 && f.Port != o.SPort && f.Port != o.DPort && f.Port != r.SPort && f.Port != r.DPort ||
		f.SPort != 0 && f.SPort != o.SPort || f.DPort != 0 && f.DPort != o.DPort {
		return false
	}
	switch f.NAT {
	case "nat":
		if _, _, _, _, ok := e.natAddrsOut(f.outside); !ok {
			return false
		}
	case "snat":
		if !e.SNAT() {
			return false
		}
	case "dnat":
		if !e.DNAT() {
			return false
		}
	}
	if f.InsideLocal.IsValid() || f.InsideGlobal.IsValid() || f.Outside.IsValid() || f.OutsideGlobal.IsValid() {
		il, ig, out, og, ok := e.natAddrsOut(f.outside)
		if !ok || f.InsideLocal.IsValid() && f.InsideLocal != il.Addr() ||
			f.InsideGlobal.IsValid() && f.InsideGlobal != ig.Addr() || f.Outside.IsValid() && f.Outside != out.Addr() && f.Outside != og.Addr() ||
			f.OutsideGlobal.IsValid() && f.OutsideGlobal != og.Addr() {
			return false
		}
	}
	return true
}

// ctFilterKeys are the query parameters parseCTFilter reads; "vrf" and
// "verbose" belong to the endpoints.
var ctFilterKeys = []string{"family", "proto", "address", "source", "destination", "port", "sport", "dport", "zone", "nat", "inside-local", "inside-global", "outside", "outside-global", "vrf", "verbose"}

// parseCTFilter reads a filter from an API query. Unknown keys are an error, so
// that a misspelt filter does not select (and clear) everything.
func parseCTFilter(q url.Values) (CTFilter, error) {
	f := anyFilter()
	for k := range q {
		if !slices.Contains(ctFilterKeys, k) {
			return f, fmt.Errorf("unknown conntrack filter %q", k)
		}
	}
	prefix := func(k string) (netip.Prefix, error) {
		s := q.Get(k)
		if s == "" {
			return netip.Prefix{}, nil
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked(), nil
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%s: bad address %q", k, s)
		}
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
	}
	addr := func(k string) (netip.Addr, error) {
		s := q.Get(k)
		if s == "" {
			return netip.Addr{}, nil
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return a, fmt.Errorf("%s: bad address %q", k, s)
		}
		return a.Unmap(), nil
	}
	port := func(k string) (uint16, error) {
		s := q.Get(k)
		if s == "" {
			return 0, nil
		}
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil || n == 0 {
			return 0, fmt.Errorf("%s: bad port %q", k, s)
		}
		return uint16(n), nil
	}
	var err error
	switch f.Family = q.Get("family"); f.Family {
	case "", "ipv4", "ipv6":
	default:
		return f, fmt.Errorf("family: want ipv4 or ipv6, not %q", f.Family)
	}
	if p := q.Get("proto"); p != "" {
		f.Proto = -1
		for n, name := range ctProtoNames {
			if name == p {
				f.Proto = n
			}
		}
		if f.Proto < 0 {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 255 {
				return f, fmt.Errorf("proto: bad protocol %q", p)
			}
			f.Proto = n
		}
	}
	if f.Addr, err = prefix("address"); err != nil {
		return f, err
	}
	if f.Src, err = prefix("source"); err != nil {
		return f, err
	}
	if f.Dst, err = prefix("destination"); err != nil {
		return f, err
	}
	if f.Port, err = port("port"); err != nil {
		return f, err
	}
	if f.SPort, err = port("sport"); err != nil {
		return f, err
	}
	if f.DPort, err = port("dport"); err != nil {
		return f, err
	}
	if z := q.Get("zone"); z != "" {
		n, err := strconv.ParseUint(z, 10, 16)
		if err != nil {
			return f, fmt.Errorf("zone: bad zone %q", z)
		}
		f.Zone = int(n)
	}
	switch f.NAT = q.Get("nat"); f.NAT {
	case "", "nat", "snat", "dnat":
	default:
		return f, fmt.Errorf("nat: want nat, snat or dnat, not %q", f.NAT)
	}
	if f.InsideLocal, err = addr("inside-local"); err != nil {
		return f, err
	}
	if f.InsideGlobal, err = addr("inside-global"); err != nil {
		return f, err
	}
	if f.Outside, err = addr("outside"); err != nil {
		return f, err
	}
	if f.OutsideGlobal, err = addr("outside-global"); err != nil {
		return f, err
	}
	return f, nil
}

// ctFilterEntries keeps the entries a filter selects.
func ctFilterEntries(es []CTEntry, f CTFilter) []CTEntry {
	var out []CTEntry
	for i := range es {
		if f.Match(&es[i]) {
			out = append(out, es[i])
		}
	}
	return out
}

// ConntrackStatus is the table's size and limit, for "show conntrack statistics".
type ConntrackStatus struct {
	Count   int            `json:"count"`
	Max     int            `json:"max"`
	ByProto map[string]int `json:"by_proto"`
	ByState map[string]int `json:"by_tcp_state,omitempty"`
	NAT     int            `json:"translated"`
}

func ctStats(es []CTEntry) ConntrackStatus {
	s := ConntrackStatus{Count: len(es), ByProto: map[string]int{}, ByState: map[string]int{}}
	for i := range es {
		e := &es[i]
		s.ByProto[e.Proto]++
		if e.State != "" {
			s.ByState[e.State]++
		}
		if e.SNAT() || e.DNAT() {
			s.NAT++
		}
	}
	return s
}
