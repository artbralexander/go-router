package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
)

// RSVP-TE on the wire (RFC 2205, 2210, 2961, 3209, 4090). No build tags and no state.
// Messages come from the network: every length is checked, lists are limited.

const (
	rsvpPath     = 1
	rsvpResv     = 2
	rsvpPathErr  = 3
	rsvpResvErr  = 4
	rsvpPathTear = 5
	rsvpResvTear = 6
	rsvpResvConf = 7
	rsvpBundle   = 12
	rsvpAck      = 13
	rsvpSrefresh = 15
	rsvpHello    = 20

	rsvpProto    = 46
	rsvpMaxSize  = 8192
	rsvpMaxList  = 512 // message IDs in one message
	rsvpMaxNodes = 128 // subobjects of a route

	rsvpFlagReduction = 0x01 // of the header: the sender does refresh reduction

	rsvpStyleFF = 0x0a
	rsvpStyleSE = 0x12

	rsvpAttrProtect = 0x01 // of SESSION_ATTRIBUTE: local protection desired
	rsvpAttrRecord  = 0x02 // label recording desired
	rsvpAttrSE      = 0x04

	rsvpAckDesired = 0x01 // of MESSAGE_ID

	// error codes and values
	rsvpErrAdmission  = 1
	rsvpValBandwidth  = 2
	rsvpErrPolicy     = 2
	rsvpValPreempted  = 5
	rsvpErrUnknownObj = 13
	rsvpErrRouting    = 24
	rsvpValBadERO     = 1
	rsvpValBadStrict  = 2
	rsvpValBadLoose   = 3
	rsvpValBadInitial = 4
	rsvpValNoRoute    = 5
	rsvpValLoop       = 7
	rsvpValNoLabel    = 9
	rsvpValBadL3PID   = 10
	rsvpErrNotify     = 25
	rsvpValRepaired   = 3
)

// rsvpSession is an LSP tunnel's session: every path of a tunnel has the same one.
type rsvpSession struct {
	Dst    netip.Addr
	Tunnel uint16
	Ext    uint32
}

// rsvpSender tells the paths of a tunnel apart.
type rsvpSender struct {
	Addr netip.Addr
	LSP  uint16
}

type rsvpHop struct {
	Addr netip.Addr
	LIH  uint32 // means something to the router that sent it, which gets it back
}

type rsvpERO struct {
	Prefix netip.Prefix
	Loose  bool
}

// rsvpRR is a subobject of a record route: an address with protection flags, or a label.
type rsvpRR struct {
	Addr  netip.Addr
	Flags uint8
	Label uint32
	IsLab bool
}

type rsvpAttr struct {
	Setup, Hold, Flags        uint8
	Name                      string
	ExclAny, InclAny, InclAll uint32
	HasAffinity               bool
}

type rsvpError struct {
	Node  netip.Addr
	Flags uint8
	Code  uint8
	Value uint16
}

func (e rsvpError) String() string {
	names := map[[2]uint16]string{
		{rsvpErrAdmission, rsvpValBandwidth}: "requested bandwidth unavailable", {rsvpErrPolicy, rsvpValPreempted}: "preempted",
		{rsvpErrRouting, rsvpValBadERO}: "bad explicit route", {rsvpErrRouting, rsvpValBadStrict}: "bad strict hop",
		{rsvpErrRouting, rsvpValBadLoose}: "bad loose hop", {rsvpErrRouting, rsvpValBadInitial}: "bad initial hop",
		{rsvpErrRouting, rsvpValNoRoute}: "no route to the destination", {rsvpErrRouting, rsvpValLoop}: "the path loops",
		{rsvpErrRouting, rsvpValNoLabel}: "no label available", {rsvpErrRouting, rsvpValBadL3PID}: "unsupported payload",
		{rsvpErrNotify, rsvpValRepaired}: "locally repaired",
	}
	n := names[[2]uint16{uint16(e.Code), e.Value}]
	if n == "" {
		n = map[uint8]string{rsvpErrAdmission: "admission control", rsvpErrPolicy: "policy control", rsvpErrUnknownObj: "unknown object",
			rsvpErrRouting: "routing problem", rsvpErrNotify: "notification"}[e.Code]
	}
	return fmt.Sprintf("%s (%d/%d) at %s", orStr(n, "error"), e.Code, e.Value, e.Node)
}

type rsvpMsgID struct {
	Flags uint8
	Epoch uint32 // 24 bits
	ID    uint32
}

type rsvpFlow struct {
	Sender rsvpSender
	Label  uint32
	RRO    []rsvpRR
}

type rsvpHelloObj struct {
	Ack      bool
	Src, Dst uint32
}

type rsvpMsg struct {
	Type, Flags, TTL uint8

	Session    rsvpSession
	HasSession bool
	Hop        *rsvpHop
	RefreshMS  uint32
	Err        *rsvpError
	Style      uint8
	LabelReq   uint16 // the payload's ethertype, 0 without a request
	ERO        []rsvpERO
	HasERO     bool
	RRO        []rsvpRR // of a Path; those of a Resv are in Flows
	HasRRO     bool
	Attr       *rsvpAttr
	FastRR     bool // a FAST_REROUTE object asks for facility backup
	Sender     *rsvpSender
	Rate       uint64 // bytes per second: SENDER_TSPEC or FLOWSPEC
	HasRate    bool
	Ads        *rsvpAds
	Flows      []rsvpFlow
	ID         *rsvpMsgID
	Acks       []rsvpMsgID // also NACKs: rsvpNack in Flags
	List       []rsvpMsgID // of a summary refresh; ID is the message's own
	Hello      *rsvpHelloObj
	Unknown    [][]byte // whole objects to pass on (class 11xxxxxx)
	BadClass   uint16   // an object that must be refused: class and type
}

// rsvpAds is the ADSPEC of a Path (RFC 2210 section 3.3): what the path offers, updated by
// every router. Nothing here uses it, but some routers refuse a Path without one.
type rsvpAds struct {
	Hops    uint32
	BW      uint64 // bytes per second, the least on the way
	Latency uint32 // microseconds
	MTU     uint32
}

// through is what goes out on an interface, for the first router (nil) and any other.
func (a *rsvpAds) through(i *rsvpIface) *rsvpAds {
	bw, mtu := uint64(0), uint32(1500)
	if i != nil {
		bw = i.Bytes
		if i.MTU > 0 {
			mtu = uint32(i.MTU)
		}
	}
	if a == nil {
		return &rsvpAds{1, bw, 0, mtu}
	}
	return &rsvpAds{a.Hops + 1, min(a.BW, bw), a.Latency, min(a.MTU, mtu)}
}

func (a *rsvpAds) encode() []byte {
	b := []byte{0, 0, 0, 10, 1, 0, 0, 8, 4, 0, 0, 1} // general parameters: 8 words
	b = append(append(b, be32(a.Hops)...), 6, 0, 0, 1)
	b = append(append(b, be32(teFloat(a.BW))...), 8, 0, 0, 1)
	b = append(append(b, be32(a.Latency)...), 10, 0, 0, 1)
	return append(append(b, be32(a.MTU)...), 5, 0, 0, 0) // controlled load, nothing to say
}

func decodeRSVPAds(v []byte) *rsvpAds {
	a := &rsvpAds{MTU: 1500}
	if len(v) < 8 || v[4] != 1 {
		return nil
	}
	for v = v[8:min(len(v), 8+4*int(binary.BigEndian.Uint16(v[6:])))]; len(v) >= 8 && v[3] == 1; v = v[8:] {
		x := binary.BigEndian.Uint32(v[4:])
		switch v[0] {
		case 4:
			a.Hops = min(x, 1<<16)
		case 6:
			a.BW = teUnfloat(v[4:])
		case 8:
			a.Latency = x
		case 10:
			a.MTU = x
		}
	}
	return a
}

const rsvpNack = 0x80 // in Flags of an entry of Acks: not a bit of the wire

func rsvpObj(b []byte, class, ctype uint8, v []byte) []byte {
	n := (len(v) + 3) &^ 3
	b = binary.BigEndian.AppendUint16(b, uint16(4+n))
	b = append(append(b, class, ctype), v...)
	return append(b, make([]byte, n-len(v))...)
}

func rsvpSpec(service uint8, rate uint64) []byte {
	b := []byte{0, 0, 0, 7, service, 0, 0, 6, 127, 0, 0, 5}
	r := be32(teFloat(rate))
	b = append(append(b, r...), be32(math.Float32bits(1000))...) // rate, bucket
	b = append(b, r...)                                          // peak
	return append(append(b, be32(0)...), be32(1500)...)
}

func rsvpSpecRate(v []byte) (uint64, bool) {
	// one service with a token bucket first (RFC 2210): both controlled load and guaranteed
	if len(v) < 32 || v[0]>>4 != 0 || v[8] != 127 {
		return 0, false
	}
	return teUnfloat(v[12:]), true
}

func rsvpRoute(rr []rsvpRR) []byte {
	var b []byte
	for _, r := range rr {
		if r.IsLab {
			b = append(append(b, 3, 8, r.Flags, 1), be32(r.Label)...)
			continue
		}
		a := r.Addr.As4()
		b = append(append(append(b, 1, 8), a[:]...), 32, r.Flags)
	}
	return b
}

func (m *rsvpMsg) encode() []byte {
	b := make([]byte, 8, 256)
	id := func(b []byte, class, ctype uint8, i rsvpMsgID) []byte {
		return rsvpObj(b, class, ctype, append(append([]byte{i.Flags &^ rsvpNack}, srLabel3(i.Epoch)...), be32(i.ID)...))
	}
	for _, a := range m.Acks {
		ct := uint8(1)
		if a.Flags&rsvpNack != 0 {
			ct = 2
		}
		b = id(b, 24, ct, a)
	}
	if m.ID != nil {
		b = id(b, 23, 1, *m.ID)
	}
	for l := m.List; len(l) > 0; { // one object per epoch
		n := 1
		for n < len(l) && l[n].Epoch == l[0].Epoch {
			n++
		}
		v := append([]byte{0}, srLabel3(l[0].Epoch)...)
		for _, x := range l[:n] {
			v = append(v, be32(x.ID)...)
		}
		b, l = rsvpObj(b, 25, 1, v), l[n:]
	}
	if m.HasSession {
		d := m.Session.Dst.As4()
		v := append(d[:], 0, 0, byte(m.Session.Tunnel>>8), byte(m.Session.Tunnel))
		b = rsvpObj(b, 1, 7, append(v, be32(m.Session.Ext)...))
	}
	if m.Hop != nil {
		b = rsvpObj(b, 3, 1, append(m.Hop.Addr.AsSlice(), be32(m.Hop.LIH)...))
	}
	if m.RefreshMS != 0 {
		b = rsvpObj(b, 5, 1, be32(m.RefreshMS))
	}
	if e := m.Err; e != nil {
		b = rsvpObj(b, 6, 1, append(e.Node.AsSlice(), e.Flags, e.Code, byte(e.Value>>8), byte(e.Value)))
	}
	if m.Style != 0 {
		b = rsvpObj(b, 8, 1, be32(uint32(m.Style)))
	}
	if m.HasERO {
		var v []byte
		for _, h := range m.ERO {
			t := byte(1)
			if h.Loose {
				t |= 0x80
			}
			a := h.Prefix.Addr().As4()
			v = append(append(append(v, t, 8), a[:]...), byte(h.Prefix.Bits()), 0)
		}
		b = rsvpObj(b, 20, 1, v)
	}
	if m.LabelReq != 0 {
		b = rsvpObj(b, 19, 1, []byte{0, 0, byte(m.LabelReq >> 8), byte(m.LabelReq)})
	}
	if a := m.Attr; a != nil {
		name := a.Name[:min(len(a.Name), 64)]
		v := append([]byte{a.Setup, a.Hold, a.Flags, byte(len(name))}, name...)
		if a.HasAffinity {
			v = append(append(append(be32(a.ExclAny), be32(a.InclAny)...), be32(a.InclAll)...), v...)
			b = rsvpObj(b, 207, 1, v)
		} else {
			b = rsvpObj(b, 207, 7, v)
		}
	}
	if m.FastRR && m.Attr != nil {
		v := append([]byte{m.Attr.Setup, m.Attr.Hold, 32, 2}, be32(teFloat(m.Rate))...) // flags 2: facility backup
		b = rsvpObj(b, 205, 1, append(v, make([]byte, 12)...))
	}
	for _, u := range m.Unknown {
		b = append(b, u...)
	}
	sender := func(b []byte, class uint8, s rsvpSender) []byte {
		return rsvpObj(b, class, 7, append(s.Addr.AsSlice(), 0, 0, byte(s.LSP>>8), byte(s.LSP)))
	}
	if m.Sender != nil {
		b = sender(b, 11, *m.Sender)
		if m.HasRate {
			b = rsvpObj(b, 12, 2, rsvpSpec(1, m.Rate))
		}
		if m.Ads != nil {
			b = rsvpObj(b, 13, 2, m.Ads.encode())
		}
		if m.HasRRO {
			b = rsvpObj(b, 21, 1, rsvpRoute(m.RRO))
		}
	}
	for i, f := range m.Flows {
		if m.HasRate && (i == 0 || m.Style == rsvpStyleFF) {
			b = rsvpObj(b, 9, 2, rsvpSpec(5, m.Rate))
		}
		b = sender(b, 10, f.Sender)
		if m.Type == rsvpResv {
			b = rsvpObj(b, 16, 1, be32(f.Label))
			if len(f.RRO) > 0 {
				b = rsvpObj(b, 21, 1, rsvpRoute(f.RRO))
			}
		}
	}
	if h := m.Hello; h != nil {
		ct := uint8(1)
		if h.Ack {
			ct = 2
		}
		b = rsvpObj(b, 22, ct, append(be32(h.Src), be32(h.Dst)...))
	}
	b[0], b[1], b[4] = 0x10|m.Flags&0x0f, m.Type, m.TTL
	binary.BigEndian.PutUint16(b[6:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[2:], rsvpSum(b))
	return b
}

func rsvpSum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)&1 != 0 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	if v := ^uint16(s); v != 0 {
		return v
	}
	return 0xffff // 0 means that there is no checksum
}

var errRSVP = errors.New("malformed RSVP message")

// decodeRSVP reads one message, or the messages of a bundle.
func decodeRSVP(b []byte) (out []*rsvpMsg, err error) {
	defer recoverInput("rsvp message", &err)
	return decodeRSVPDepth(b, true)
}

func decodeRSVPDepth(b []byte, bundles bool) ([]*rsvpMsg, error) {
	if len(b) < 8 || len(b) > rsvpMaxSize || b[0]>>4 != 1 {
		return nil, errRSVP
	}
	n := int(binary.BigEndian.Uint16(b[6:]))
	if n < 8 || n > len(b) || n&3 != 0 {
		return nil, errRSVP
	}
	if b[2]|b[3] != 0 && rsvpSum(b[:n]) != 0xffff {
		return nil, errors.New("RSVP message with a wrong checksum")
	}
	m := &rsvpMsg{Type: b[1], Flags: b[0] & 0x0f, TTL: b[4]}
	b = b[8:n]
	if m.Type == rsvpBundle {
		if !bundles {
			return nil, errRSVP
		}
		var out []*rsvpMsg
		for len(b) >= 8 {
			l := int(binary.BigEndian.Uint16(b[6:]))
			if l < 8 || l > len(b) {
				return nil, errRSVP
			}
			sub, err := decodeRSVPDepth(b[:l], false)
			if err != nil {
				return nil, err
			}
			out, b = append(out, sub...), b[l:]
		}
		return out, nil
	}
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errRSVP
		}
		l := int(binary.BigEndian.Uint16(b))
		if l < 4 || l&3 != 0 || l > len(b) {
			return nil, errRSVP
		}
		if err := m.object(b[:l]); err != nil {
			return nil, err
		}
		b = b[l:]
	}
	return []*rsvpMsg{m}, nil
}

func (m *rsvpMsg) object(o []byte) error {
	class, ctype, v := o[2], o[3], o[4:]
	u32 := binary.BigEndian.Uint32
	addr := func(b []byte) netip.Addr { return netip.AddrFrom4([4]byte(b)) }
	need := func(n int) bool { return len(v) >= n }
	switch k := uint16(class)<<8 | uint16(ctype); k {
	case 1<<8 | 7:
		if !need(12) {
			return errRSVP
		}
		m.Session, m.HasSession = rsvpSession{addr(v), binary.BigEndian.Uint16(v[6:]), u32(v[8:])}, true
	case 3<<8 | 1:
		if !need(8) {
			return errRSVP
		}
		m.Hop = &rsvpHop{addr(v), u32(v[4:])}
	case 5<<8 | 1:
		if !need(4) {
			return errRSVP
		}
		m.RefreshMS = u32(v)
	case 6<<8 | 1:
		if !need(8) {
			return errRSVP
		}
		m.Err = &rsvpError{addr(v), v[4], v[5], binary.BigEndian.Uint16(v[6:])}
	case 8<<8 | 1:
		if !need(4) {
			return errRSVP
		}
		m.Style = v[3] & 0x1f
	case 9<<8 | 2, 12<<8 | 2:
		r, ok := rsvpSpecRate(v)
		if !ok {
			return errRSVP
		}
		m.Rate, m.HasRate = max(m.Rate, r), true
	case 10<<8 | 7, 11<<8 | 7:
		if !need(8) {
			return errRSVP
		}
		s := rsvpSender{addr(v), binary.BigEndian.Uint16(v[6:])}
		if class == 11 {
			m.Sender = &s
		} else if len(m.Flows) < rsvpMaxNodes {
			m.Flows = append(m.Flows, rsvpFlow{Sender: s})
		} else {
			return errRSVP
		}
	case 16<<8 | 1:
		if !need(4) || len(m.Flows) == 0 {
			return errRSVP
		}
		m.Flows[len(m.Flows)-1].Label = u32(v[len(v)-4:]) // of several the top one is ours to use
	case 19<<8 | 1:
		if !need(4) {
			return errRSVP
		}
		m.LabelReq = binary.BigEndian.Uint16(v[2:])
	case 20<<8 | 1:
		m.HasERO = true
		for len(v) > 0 {
			if len(v) < 2 || int(v[1]) < 4 || int(v[1]) > len(v) || len(m.ERO) >= rsvpMaxNodes {
				return errRSVP
			}
			if v[0]&0x7f != 1 || v[1] != 8 || v[6] > 32 {
				m.ERO = append(m.ERO, rsvpERO{}) // a kind of hop we cannot follow: refused when its turn comes
			} else {
				m.ERO = append(m.ERO, rsvpERO{netip.PrefixFrom(addr(v[2:]), int(v[6])), v[0]&0x80 != 0})
			}
			v = v[v[1]:]
		}
	case 21<<8 | 1:
		var rr []rsvpRR
		for len(v) > 0 {
			if len(v) < 2 || v[1] < 4 || int(v[1]) > len(v) || len(rr) >= rsvpMaxNodes {
				return errRSVP
			}
			switch {
			case v[0] == 1 && v[1] == 8:
				rr = append(rr, rsvpRR{Addr: addr(v[2:]), Flags: v[7]})
			case v[0] == 3 && v[1] == 8:
				rr = append(rr, rsvpRR{IsLab: true, Flags: v[2], Label: u32(v[4:])})
			}
			v = v[v[1]:]
		}
		if n := len(m.Flows); n > 0 {
			m.Flows[n-1].RRO = rr
		} else {
			m.RRO, m.HasRRO = rr, true
		}
	case 22<<8 | 1, 22<<8 | 2:
		if !need(8) {
			return errRSVP
		}
		m.Hello = &rsvpHelloObj{ctype == 2, u32(v), u32(v[4:])}
	case 23<<8 | 1, 24<<8 | 1, 24<<8 | 2:
		if !need(8) {
			return errRSVP
		}
		i := rsvpMsgID{v[0] &^ rsvpNack, srGet3(v[1:]), u32(v[4:])}
		if class == 23 {
			m.ID = &i
			break
		}
		if ctype == 2 {
			i.Flags |= rsvpNack
		}
		if len(m.Acks) < rsvpMaxList {
			m.Acks = append(m.Acks, i)
		}
	case 25<<8 | 1:
		if !need(4) {
			return errRSVP
		}
		ep := srGet3(v[1:])
		for v = v[4:]; len(v) >= 4 && len(m.List) < rsvpMaxList; v = v[4:] {
			m.List = append(m.List, rsvpMsgID{Epoch: ep, ID: u32(v)})
		}
	case 205<<8 | 1:
		if !need(4) {
			return errRSVP
		}
		m.FastRR = true
	case 207<<8 | 1, 207<<8 | 7:
		a := &rsvpAttr{}
		if ctype == 1 {
			if !need(12) {
				return errRSVP
			}
			a.HasAffinity, a.ExclAny, a.InclAny, a.InclAll = true, u32(v), u32(v[4:]), u32(v[8:])
			v = v[12:]
		}
		if !need(4) || len(v) < 4+int(v[3]) || v[0] > 7 || v[1] > 7 {
			return errRSVP
		}
		a.Setup, a.Hold, a.Flags, a.Name = v[0], v[1], v[2], printable(string(v[4:4+int(v[3])]))
		m.Attr = a
	case 13<<8 | 2:
		m.Ads = decodeRSVPAds(v)
	default:
		switch class {
		case 4, 13, 14, 15: // integrity (none configured), another ADSPEC, policy data, confirmation
			return nil
		}
		switch {
		case class < 0x80:
			if m.BadClass == 0 {
				m.BadClass = uint16(class)<<8 | uint16(ctype)
			}
		case class >= 0xc0 && len(m.Unknown) < 8:
			m.Unknown = append(m.Unknown, append([]byte(nil), o...))
		}
	}
	return nil
}

// ipPacket is the IPv4 packet of a message, with the router alert option where it is
// asked for: that makes every router on the way look at it (RFC 2113).
func (p *rsvpPacket) ipPacket(id uint16) []byte {
	hl := 20
	if p.Alert {
		hl = 24
	}
	b := make([]byte, hl, hl+len(p.Data))
	b[0], b[1] = 0x40|byte(hl/4), 0xc0 // internetwork control
	binary.BigEndian.PutUint16(b[2:], uint16(hl+len(p.Data)))
	binary.BigEndian.PutUint16(b[4:], id)
	b[8], b[9] = p.TTL, rsvpProto
	src, dst := p.Src.As4(), p.Dst.As4()
	copy(b[12:], src[:])
	copy(b[16:], dst[:])
	if p.Alert {
		b[20], b[21] = 0x94, 4
	}
	binary.BigEndian.PutUint16(b[10:], ipChecksum(b))
	return append(b, p.Data...)
}

// readIPv4 takes a received packet apart.
func readRSVPPacket(b []byte) (src netip.Addr, ttl uint8, data []byte, ok bool) {
	if len(b) < 20 || b[0]>>4 != 4 || b[9] != rsvpProto {
		return src, 0, nil, false
	}
	hl, n := int(b[0]&15)*4, int(binary.BigEndian.Uint16(b[2:]))
	if hl < 20 || n < hl || n > len(b) {
		return src, 0, nil, false
	}
	return netip.AddrFrom4([4]byte(b[12:16])), b[8], b[hl:n], true
}
