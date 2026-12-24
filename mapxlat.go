package main

// MAP: the packets. A mapDomain is what one interface works with: the router's own end,
// the rules for other customers and the way to everybody else. MAP-T uses NAT64's header
// translation (siit) with the addresses from here; MAP-E puts the IPv4 packet into an
// IPv6 packet. The router is a customer edge (CE), whose IPv4 side has one address and
// some of its ports, or a border relay (BR), whose IPv4 side is the Internet and which
// works the other customers' addresses out from the rules.

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

type mapDomain struct {
	encap bool // MAP-E
	br    bool

	// CE: this router's rule, IPv4 prefix (a /32 unless it has more than an address),
	// port set and IPv6 address
	rule mapRule
	v4   netip.Prefix
	psid uint16
	self netip.Addr // BR, MAP-E: its own address

	fwd []mapRule    // direct customers, longest IPv4 prefix first; BR: all of them
	dmr netip.Prefix // MAP-T: everybody else
	brs []netip.Addr // MAP-E: the relays; packets go to the first

	frags *mapFrags
}

// mapPorts reads the ports a packet is mapped by: TCP and UDP ports, the identifier of an
// echo, and for an ICMP error those of the packet it quotes, turned round.
func mapPorts(proto byte, l4 []byte, v6 bool) (src, dst uint16, ok bool) {
	switch proto {
	case 6, 17, 33, 132, 136:
		if len(l4) >= 4 {
			return binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:]), true
		}
	case 1, 58:
		if len(l4) < 8 || v6 != (proto == 58) {
			return 0, 0, false
		}
		t := l4[0]
		if !v6 && (t == 0 || t == 8) || v6 && (t == 128 || t == 129) {
			id := binary.BigEndian.Uint16(l4[4:])
			return id, id, true
		}
		q := l4[8:]
		if v6 && t < 128 && len(q) >= 40 && q[0]>>4 == 6 && q[6] != 58 {
			dst, src, ok = mapPorts(q[6], q[40:], true)
		} else if v6 && t < 128 && len(q) >= 48 && q[0]>>4 == 6 && q[40] >= 128 {
			dst, src, ok = mapPorts(58, q[40:], true)
		} else if !v6 && (t == 3 || t == 11 || t == 12) && len(q) >= 20 && q[0]>>4 == 4 {
			ihl := int(q[0]&15) * 4
			if ihl < 20 || len(q) < ihl+8 || binary.BigEndian.Uint16(q[6:])&0x1fff != 0 || q[9] == 1 && q[ihl] != 0 && q[ihl] != 8 {
				return 0, 0, false
			}
			dst, src, ok = mapPorts(q[9], q[ihl:], false)
		}
		return src, dst, ok
	}
	return 0, 0, false
}

// own6 is the IPv6 address of the near side: this customer's, or what an address of the
// Internet looks like behind a border relay.
func (d *mapDomain) own6(v4 netip.Addr, port uint16, known bool) (netip.Addr, bool) {
	if d.br {
		if d.encap {
			return d.self, hostUnicast4(v4)
		}
		return nat64Embed(d.dmr, v4), d.outside(v4)
	}
	if !d.v4.Contains(v4) || known && !d.ownPort(port) {
		return netip.Addr{}, false
	}
	if d.encap {
		v4 = d.v4.Addr()
	}
	return d.rule.addr(v4, d.psid), true
}

// outside is an address that the default mapping rule can stand for. A border relay sends
// for customers too: those that do not know each other's rules talk through it.
func (d *mapDomain) outside(v4 netip.Addr) bool {
	return hostUnicast4(v4) && (d.dmr != nat64WKP || global4(v4))
}

func (d *mapDomain) ownPort(port uint16) bool {
	p, ok := d.rule.psidOf(port)
	return ok && p == d.psid
}

// own4 is the reverse, for MAP-T.
func (d *mapDomain) own4(v6 netip.Addr, port uint16, known bool) (netip.Addr, bool) {
	if d.br {
		v4, ok := nat64Extract(d.dmr, v6)
		return v4, ok && d.outside(v4)
	}
	v4, psid, ok := d.rule.split(v6)
	return v4, ok && psid == d.psid && d.v4.Contains(v4) && (!known || d.ownPort(port))
}

func (d *mapDomain) ruleFor(v4 netip.Addr) *mapRule {
	for i := range d.fwd {
		if d.fwd[i].V4.Contains(v4) {
			return &d.fwd[i]
		}
	}
	return nil
}

// far6 is where an IPv4 destination is: another customer or everybody else. A packet
// whose port is not known goes the long way, through the border relay.
func (d *mapDomain) far6(v4 netip.Addr, port uint16, known bool) (netip.Addr, bool) {
	if r := d.ruleFor(v4); r != nil {
		psid, ok := r.psidOf(port)
		if r.PSIDLen > 0 && !known || !ok || r.EA == 0 && psid != r.PSID {
			if d.br {
				return netip.Addr{}, false
			}
		} else {
			if keep := r.v4Bits(); d.encap && keep < 32 {
				v4 = netip.PrefixFrom(v4, keep).Masked().Addr()
			}
			return r.addr(v4, psid), true
		}
	} else if d.br {
		return netip.Addr{}, false
	}
	if d.encap {
		return d.brs[0], hostUnicast4(v4)
	}
	return nat64Embed(d.dmr, v4), d.outside(v4)
}

// from reports whether a sender may use an IPv4 address and port: every customer only
// its own (RFC 7597 section 8.1, RFC 7599 section 8.1).
func (r *mapRule) from(v6, v4 netip.Addr, port uint16, known, encap bool) bool {
	a4, psid, ok := r.split(v6)
	if !ok || !r.V4.Contains(v4) {
		return false
	}
	if keep := r.v4Bits(); encap && keep < 32 {
		v4 = netip.PrefixFrom(v4, keep).Masked().Addr()
	}
	if a4 != v4 {
		return false
	}
	p, ok := r.psidOf(port)
	return !known || ok && p == psid
}

// far4 is the IPv4 address of a sender, for MAP-T.
func (d *mapDomain) far4(v6 netip.Addr, port uint16, known bool) (netip.Addr, bool) {
	if !d.br && d.dmr.Contains(v6) {
		v4, ok := nat64Extract(d.dmr, v6)
		return v4, ok && nat64Embed(d.dmr, v4) == v6 && hostUnicast4(v4)
	}
	for i := range d.fwd {
		if r := &d.fwd[i]; r.V6.Contains(v6) {
			if v4, _, ok := r.split(v6); ok && r.from(v6, v4, port, known, false) {
				return v4, true
			}
		}
	}
	return netip.Addr{}, false
}

func (d *mapDomain) map64(src, dst netip.Addr, m xlatMsg) (src4, dst4 netip.Addr, ok bool) {
	sp, dp, known := mapPorts(m.proto, m.l4, true)
	if m.inner { // the packet we sent
		if src4, ok = d.own4(src, sp, known); ok {
			dst4, ok = d.far4(dst, dp, known)
		}
		return src4, dst4, ok
	}
	if dst4, ok = d.own4(dst, dp, known); !ok {
		return src4, dst4, false
	}
	if src4, ok = d.far4(src, sp, known); !ok && m.icmpErr && !d.dmr.Contains(src) {
		src4, ok = xlatDummy, true // a router on the way
	}
	return src4, dst4, ok
}

func (d *mapDomain) map46(src, dst netip.Addr, m xlatMsg) (src6, dst6 netip.Addr, ok bool) {
	sp, dp, known := mapPorts(m.proto, m.l4, false)
	if m.inner { // the packet we delivered
		if dst6, ok = d.own6(dst, dp, known); ok {
			src6, ok = d.far6(src, sp, known)
		}
		return src6, dst6, ok
	}
	dp, known = d.frags.port(src, dst, m, dp, known)
	if dst6, ok = d.far6(dst, dp, known); !ok {
		return src6, dst6, false
	}
	if src6, ok = d.own6(src, sp, known && m.l4 != nil); !ok && m.icmpErr {
		switch { // from a router without an address of its own here
		case !d.br:
			src6, ok = d.rule.addr(d.v4.Addr(), d.psid), true
		case !d.encap:
			src6, ok = nat64Embed(d.dmr, src), hostUnicast4(src)
		}
	}
	return src6, dst6, ok
}

// ---------------------------------------------------------------------------
// fragments: only the first has the ports

type fragKey struct {
	src, dst netip.Addr
	id       uint32
	proto    byte
}

const (
	mapFragLife = 5 * time.Second
	mapFragMax  = 1024
	reasmMax    = 64
)

// mapFrags remembers the port of fragmented packets for their later fragments.
type mapFrags struct {
	mu sync.Mutex
	m  map[fragKey]mapFrag

	reasm map[fragKey]*reasmBuf // MAP-E: IPv6 fragments
	now   func() time.Time
}

type mapFrag struct {
	port uint16
	at   time.Time
}

func newMapFrags() *mapFrags {
	return &mapFrags{m: map[fragKey]mapFrag{}, reasm: map[fragKey]*reasmBuf{}, now: time.Now}
}

func (f *mapFrags) port(src, dst netip.Addr, m xlatMsg, port uint16, known bool) (uint16, bool) {
	if !m.frag || f == nil {
		return port, known
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	k, now := fragKey{src, dst, m.fragID, m.proto}, f.now()
	if m.l4 == nil {
		e, ok := f.m[k]
		return e.port, ok && now.Sub(e.at) < mapFragLife
	}
	if known {
		if len(f.m) >= mapFragMax {
			for k, e := range f.m {
				if now.Sub(e.at) >= mapFragLife {
					delete(f.m, k)
				}
			}
			for k := range f.m { // still full: any
				if len(f.m) < mapFragMax {
					break
				}
				delete(f.m, k)
			}
		}
		f.m[k] = mapFrag{port, now}
	}
	return port, known
}

type reasmBuf struct {
	at    time.Time
	parts []reasmPart
	total int // 0 until the last fragment is here
	have  int
}

type reasmPart struct {
	off  int
	data []byte
}

// join takes a fragment of an IPv6 packet that holds IPv4 and returns the whole payload
// when it is complete. Overlapping fragments spoil the packet (RFC 5722).
func (f *mapFrags) join(src, dst netip.Addr, id uint32, off int, more bool, data []byte) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, now := fragKey{src, dst, id, 4}, f.now()
	b := f.reasm[k]
	if b != nil && now.Sub(b.at) >= mapFragLife {
		delete(f.reasm, k)
		b = nil
	}
	if len(data) == 0 || more && len(data)%8 != 0 || off+len(data) > 0xffff {
		return nil
	}
	if b == nil {
		if len(f.reasm) >= reasmMax {
			var old fragKey
			first := true
			for k, x := range f.reasm {
				if first || x.at.Before(f.reasm[old].at) {
					old, first = k, false
				}
			}
			delete(f.reasm, old)
		}
		b = &reasmBuf{at: now}
		f.reasm[k] = b
	}
	for _, p := range b.parts {
		if off < p.off+len(p.data) && p.off < off+len(data) {
			b.total, b.have, b.parts = -1, 0, nil
		}
	}
	if !more {
		if b.total == 0 {
			b.total = off + len(data)
		}
	}
	if b.total < 0 || b.total > 0 && off+len(data) > b.total || len(b.parts) >= 128 {
		b.total, b.have, b.parts = -1, 0, nil // stays until it is old: nothing of it passes
		return nil
	}
	b.parts = append(b.parts, reasmPart{off, append([]byte(nil), data...)})
	if b.have += len(data); b.total == 0 || b.have != b.total {
		return nil
	}
	out := make([]byte, b.total)
	for _, p := range b.parts {
		copy(out[p.off:], p.data)
	}
	delete(f.reasm, k)
	return out
}

// ---------------------------------------------------------------------------
// MAP-E

// handleEncap is clatXlat.handle for an interface that encapsulates.
func (x *clatXlat) handleEncap(s *clatSnap, p, out []byte, write func([]byte)) {
	d := s.mapd
	if p[0]>>4 == 6 {
		if len(p) < 40 || p[24] == 0xff || p[8] == 0xfe && p[9]&0xc0 == 0x80 {
			return
		}
		x.stats.in6.Add(1)
		if r := d.decap(p, x); r != nil {
			x.stats.out4.Add(1)
			write(r)
			return
		}
		x.stats.dropped.Add(1)
		return
	}
	if p[0]>>4 != 4 || p[16]&0xf0 == 0xe0 || [4]byte(p[16:20]) == [4]byte{255, 255, 255, 255} {
		return
	}
	x.stats.in4.Add(1)
	ihl, total := int(p[0]&15)*4, int(binary.BigEndian.Uint16(p[2:]))
	if ihl < 20 || total < ihl || total > len(p) {
		x.stats.dropped.Add(1)
		return
	}
	p = p[:total]
	limit := s.mtu6 - 40
	pkts := [][]byte{p}
	if total > limit {
		if p[6]&0x40 != 0 {
			x.stats.tooBig.Add(1)
			if x.mayError() {
				if e := icmp4TooBig(p, limit); e != nil {
					write(e)
				}
			}
			x.stats.dropped.Add(1)
			return
		}
		x.stats.fragmented.Add(1)
		pkts = fragment4(p, limit)
	}
	sent := false
	for _, q := range pkts {
		src6, dst6, ok := d.map46(netip.AddrFrom4([4]byte(q[12:16])), netip.AddrFrom4([4]byte(q[16:20])), xlatMsg4(q))
		if !ok {
			continue
		}
		h := out[:40]
		h[0], h[1], h[2], h[3] = 0x60|q[1]>>4, q[1]<<4, 0, 0
		binary.BigEndian.PutUint16(h[4:], uint16(len(q)))
		h[6], h[7] = 4, 64
		copy(h[8:24], src6.AsSlice())
		copy(h[24:40], dst6.AsSlice())
		write(out[:40+copy(out[40:], q)])
		sent = true
	}
	if sent {
		x.stats.out6.Add(1)
	} else {
		x.stats.dropped.Add(1)
	}
}

// xlatMsg4 describes an IPv4 packet whose header was checked, as siit does.
func xlatMsg4(p []byte) xlatMsg {
	ihl, fl := int(p[0]&15)*4, binary.BigEndian.Uint16(p[6:])
	m := xlatMsg{proto: p[9], icmpErr: icmp4Error(p, ihl), frag: fl&0x3fff != 0, fragID: uint32(binary.BigEndian.Uint16(p[4:]))}
	if fl&0x1fff == 0 {
		m.l4 = p[ihl:]
	}
	return m
}

// decap returns the IPv4 packet in p, an IPv6 packet, or nil. An ICMPv6 error about a
// packet of ours becomes one for its IPv4 sender.
func (d *mapDomain) decap(p []byte, x *clatXlat) []byte {
	plen := int(binary.BigEndian.Uint16(p[4:]))
	if 40+plen > len(p) {
		return nil
	}
	p = p[:40+plen]
	src, dst := netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
	if d.br && dst != d.self || !d.br && dst != d.rule.addr(d.v4.Addr(), d.psid) {
		return nil
	}
	nh, b := p[6], p[40:]
	for (nh == 0 || nh == 60) && len(b) >= 8 && len(b) >= (int(b[1])+1)*8 { // the encapsulation limit of Linux and others
		nh, b = b[0], b[(int(b[1])+1)*8:]
	}
	if nh == 58 {
		return d.icmp6Error(b, dst, x)
	}
	if nh == 44 && len(b) > 8 && b[0] == 4 {
		v := binary.BigEndian.Uint16(b[2:])
		if b = d.frags.join(src, dst, binary.BigEndian.Uint32(b[4:]), int(v&0xfff8), v&1 != 0, b[8:]); b == nil {
			return nil
		}
		nh = 4
	}
	if nh != 4 || len(b) < 20 || b[0]>>4 != 4 {
		return nil
	}
	ihl, total := int(b[0]&15)*4, int(binary.BigEndian.Uint16(b[2:]))
	if ihl < 20 || total < ihl || total > len(b) || fold(sum16(b[:ihl])) != 0xffff {
		return nil
	}
	b = b[:total]
	s4, d4 := netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
	m := xlatMsg4(b)
	sp, dp, known := mapPorts(m.proto, m.l4, false)
	if !d.sender(src, s4, sp, known) {
		return nil
	}
	if _, ok := d.own6(d4, dp, known); !ok {
		return nil
	}
	return b
}

// sender checks the source of a decapsulated packet: a border relay may send for
// everybody, a customer for itself.
func (d *mapDomain) sender(v6, v4 netip.Addr, port uint16, known bool) bool {
	if !hostUnicast4(v4) {
		return false
	}
	for _, a := range d.brs {
		if a == v6 {
			return true
		}
	}
	for i := range d.fwd {
		if d.fwd[i].from(v6, v4, port, known, true) {
			return true
		}
	}
	return false
}

func (d *mapDomain) icmp6Error(b []byte, self netip.Addr, x *clatXlat) []byte {
	if len(b) < 8+40+28 || b[0] != 1 && b[0] != 2 && b[0] != 3 || !x.mayError() {
		return nil
	}
	q := b[8:]
	if q[0]>>4 != 6 || q[6] != 4 || netip.AddrFrom16([16]byte(q[8:24])) != self {
		return nil
	}
	mtu := 0
	if b[0] == 2 {
		mtu = int(max(1280, min(binary.BigEndian.Uint32(b[4:]), 0xffff))) - 40
	}
	in := q[40:]
	if in[0]>>4 != 4 {
		return nil
	}
	if s := netip.AddrFrom4([4]byte(in[12:16])); d.br && !hostUnicast4(s) || !d.br && !d.v4.Contains(s) {
		return nil
	}
	e := icmp4TooBig(in, mtu)
	if e != nil && mtu == 0 { // host unreachable, or time exceeded in transit
		if e[21] = 1; b[0] == 3 {
			e[20], e[21] = 11, 0
		}
		e[22], e[23] = 0, 0
		binary.BigEndian.PutUint16(e[22:], ^fold(sum16(e[20:])))
	}
	return e
}
